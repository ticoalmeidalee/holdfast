//! Passwords kept on this PC in one encrypted file: magic, salt, nonce, AES-256-GCM ciphertext, tag.
use crate::store;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{Ordering, compiler_fence};
use windows_sys::Win32::Security::Cryptography::*;
use windows_sys::Win32::System::Console::*;

/// The version digit also stands for the iteration count, so a tampered file cannot choose a weaker or endless one.
const MAGIC: &[u8; 8] = b"HFVAULT1";
const ITERATIONS: u64 = 600_000;
const SALT: usize = 16;
const NONCE: usize = 12;
const TAG: usize = 16;
const HEADER: usize = MAGIC.len() + SALT + NONCE;
const MIN_MASTER: usize = 10;
const MASTER_VARIABLE: &str = "HOLDFAST_VAULT_PASS";
const CLASSES: [&str; 4] =
    ["ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789", "!#$%&()*+,-.:;=?@[]^_{}~"];
const USAGE: &str = "use holdfast vault status, create, list, add <title> <username> [url] or generate [length]";

/// Has no Debug on purpose, so a password cannot end up in a message or a log by accident.
#[derive(Serialize, Deserialize, Clone)]
pub struct Entry {
    pub id: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub updated: u64,
}

impl Drop for Entry {
    fn drop(&mut self) {
        // SAFETY: zeros are valid UTF-8.
        unsafe {
            wipe(self.password.as_bytes_mut());
            wipe(self.notes.as_bytes_mut());
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Default)]
pub struct VaultData {
    pub entries: Vec<Entry>,
}

/// Bytes that are overwritten before their memory is given back.
struct Secret(Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl Secret {
    fn text(&self) -> Result<&str, String> {
        std::str::from_utf8(&self.0).map_err(|_| "that is not valid text".into())
    }
}

fn wipe(bytes: &mut [u8]) {
    for b in bytes {
        // SAFETY: b is a valid reference. Volatile, because the compiler drops writes nobody reads.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}

fn path() -> PathBuf {
    store::data_dir().join("vault.hfv")
}

/// A vault that cannot be checked counts as present, so it is never replaced by an empty one.
fn present(path: &Path) -> bool {
    path.try_exists().unwrap_or(true)
}

pub fn exists() -> bool {
    present(&path())
}

/// Cross-process non-truncating file lock covering read-authenticate-mutate-save transactions.
fn lock_vault(vault_path: &Path) -> Result<fs::File, String> {
    let lock_path = vault_path.with_extension("lock");
    if let Some(parent) = lock_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("could not open vault lock: {e}"))?;
    file.lock().map_err(|e| format!("could not lock the vault: {e}"))?;
    Ok(file)
}

/// Cryptographically random 128-bit entry identifier.
pub fn new_id() -> Result<String, String> {
    Ok(store::hex(&random::<16>()?))
}

pub fn create(master: &str) -> Result<(), String> {
    create_at(&path(), master, ITERATIONS)
}

pub fn unlock(master: &str) -> Result<VaultData, String> {
    let _lock = lock_vault(&path())?;
    unlock_at(&path(), master, ITERATIONS)
}

/// Atomically adds one entry under the cross-process vault lock, preventing lost concurrent edits.
pub fn add_entry(master: &str, entry: Entry) -> Result<VaultData, String> {
    add_entry_at(&path(), master, entry, ITERATIONS)
}

/// Atomically removes exactly one entry matching `id` under the cross-process vault lock; refuses ambiguous IDs.
pub fn delete_entry(master: &str, id: &str) -> Result<VaultData, String> {
    delete_entry_at(&path(), master, id, ITERATIONS)
}

fn add_entry_at(path: &Path, master: &str, mut entry: Entry, iterations: u64) -> Result<VaultData, String> {
    let _lock = lock_vault(path)?;
    let mut data = unlock_at(path, master, iterations)?;
    if entry.id.is_empty() || data.entries.iter().any(|e| e.id == entry.id) {
        entry.id = new_id()?;
    }
    data.entries.push(entry);
    let file = seal(master, &data, iterations)?;
    store::write_atomic(path, &file).map_err(|e| format!("could not save the vault: {e}"))?;
    Ok(data)
}

fn delete_entry_at(path: &Path, master: &str, id: &str, iterations: u64) -> Result<VaultData, String> {
    let _lock = lock_vault(path)?;
    let mut data = unlock_at(path, master, iterations)?;
    let matches = data.entries.iter().filter(|e| e.id == id).count();
    if matches == 0 {
        return Err("no vault entry has that identifier".into());
    }
    if matches > 1 {
        return Err("multiple vault entries share that identifier; refusing ambiguous deletion".into());
    }
    data.entries.retain(|e| e.id != id);
    let file = seal(master, &data, iterations)?;
    store::write_atomic(path, &file).map_err(|e| format!("could not save the vault: {e}"))?;
    Ok(data)
}

fn create_at(path: &Path, master: &str, iterations: u64) -> Result<(), String> {
    let _lock = lock_vault(path)?;
    if present(path) {
        return Err("there already is a password vault".into());
    }
    save_at(path, master, &VaultData::default(), iterations)
}

fn unlock_at(path: &Path, master: &str, iterations: u64) -> Result<VaultData, String> {
    if !present(path) {
        return Err("there is no password vault yet. Run holdfast vault create".into());
    }
    let file = fs::read(path).map_err(|e| format!("could not read the vault: {e}"))?;
    open(master, &file, iterations)
}

fn save_at(path: &Path, master: &str, data: &VaultData, iterations: u64) -> Result<(), String> {
    if present(path) {
        // A mistyped passphrase here would lock the owner out of everything already stored.
        unlock_at(path, master, iterations)?;
    }
    let file = seal(master, data, iterations)?;
    store::write_atomic(path, &file).map_err(|e| format!("could not save the vault: {e}"))
}

fn seal(master: &str, data: &VaultData, iterations: u64) -> Result<Vec<u8>, String> {
    if master.chars().count() < MIN_MASTER {
        return Err(format!("the master passphrase needs at least {MIN_MASTER} characters"));
    }
    // JSON writes a byte as six at most. Room for all of it up front, because growing would leave copies behind.
    let text = |e: &Entry| [&e.id, &e.title, &e.username, &e.password, &e.url, &e.notes].iter().map(|s| s.len()).sum::<usize>();
    let room = 64 + data.entries.iter().map(|e| 128 + 6 * text(e)).sum::<usize>();
    let mut plain = Secret(Vec::with_capacity(room));
    serde_json::to_writer(&mut plain.0, data).map_err(|_| "could not encode the vault")?;

    let mut file = MAGIC.to_vec();
    file.extend(random::<SALT>()?);
    file.extend(random::<NONCE>()?);
    file.resize(HEADER + plain.0.len(), 0);
    let (header, sealed) = file.split_at_mut(HEADER);
    let (salt, nonce) = header[MAGIC.len()..].split_at(SALT);
    let key = derive(master, salt, iterations)?;
    let mut tag = [0; TAG];
    if !crypt(true, &key, nonce, header, &mut tag, &plain.0, sealed)? {
        return Err("Windows could not encrypt the vault".into());
    }
    file.extend(tag);
    Ok(file)
}

fn open(master: &str, file: &[u8], iterations: u64) -> Result<VaultData, String> {
    if file.len() < HEADER + TAG || !file.starts_with(MAGIC) {
        return Err("the vault file is damaged or not a Holdfast vault".into());
    }
    let (header, rest) = file.split_at(HEADER);
    let (sealed, tag) = rest.split_at(rest.len() - TAG);
    let (salt, nonce) = header[MAGIC.len()..].split_at(SALT);
    let key = derive(master, salt, iterations)?;
    let mut plain = Secret(vec![0; sealed.len()]);
    if !crypt(false, &key, nonce, header, &mut tag.try_into().unwrap(), sealed, &mut plain.0)? {
        return Err("wrong master passphrase, or the vault file is damaged".into());
    }
    // The parser's own message could quote what it read.
    serde_json::from_slice(&plain.0).map_err(|_| "the vault holds data this version cannot read".into())
}

fn derive(master: &str, salt: &[u8], iterations: u64) -> Result<Secret, String> {
    let mut key = Secret(vec![0; 32]);
    // SAFETY: every pointer comes with the length of the slice it points into.
    let status = unsafe {
        BCryptDeriveKeyPBKDF2(
            BCRYPT_HMAC_SHA256_ALG_HANDLE,
            master.as_ptr(), size(master.as_bytes())?,
            salt.as_ptr(), size(salt)?,
            iterations,
            key.0.as_mut_ptr(), 32,
            0,
        )
    };
    if status == 0 { Ok(key) } else { Err(format!("Windows could not derive the vault key ({status:#x})")) }
}

/// AES-256-GCM. False when Windows refuses, which for decryption means a wrong key or altered data.
fn crypt(
    encrypt: bool, key: &Secret, nonce: &[u8], header: &[u8], tag: &mut [u8; TAG], input: &[u8], output: &mut [u8],
) -> Result<bool, String> {
    assert_eq!(input.len(), output.len());
    let len = size(input)?;
    let mut info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
        cbSize: size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
        dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
        pbNonce: nonce.as_ptr() as _,
        cbNonce: size(nonce)?,
        pbAuthData: header.as_ptr() as _,
        cbAuthData: size(header)?,
        pbTag: tag.as_mut_ptr(),
        cbTag: TAG as u32,
        ..Default::default()
    };
    let (info, iv) = (&raw mut info as *const _, std::ptr::null_mut());
    let (mut handle, mut done) = (std::ptr::null_mut(), 0);
    // SAFETY: every pointer comes with its length and outlives the calls. Windows only reads the nonce and header.
    // The key handle is used only when it was created, and destroying it wipes the key inside.
    unsafe {
        if BCryptGenerateSymmetricKey(BCRYPT_AES_GCM_ALG_HANDLE, &mut handle, std::ptr::null_mut(), 0, key.0.as_ptr(), size(&key.0)?, 0) != 0 {
            return Err("Windows could not load the vault key".into());
        }
        let work = if encrypt { BCryptEncrypt } else { BCryptDecrypt };
        let status = work(handle, input.as_ptr(), len, info, iv, 0, output.as_mut_ptr(), len, &mut done, 0);
        BCryptDestroyKey(handle);
        Ok(status == 0 && done == len)
    }
}

fn size(bytes: &[u8]) -> Result<u32, String> {
    bytes.len().try_into().map_err(|_| "that is too much data for the vault".into())
}

fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    // SAFETY: the pointer and length describe the local array.
    let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), bytes.as_mut_ptr(), N as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status == 0 { Ok(bytes) } else { Err(format!("Windows could not supply random data ({status:#x})")) }
}

/// Always holds an uppercase letter, a lowercase letter, a digit and a symbol. The length is kept within 12 to 128.
pub fn generate_password(len: usize) -> Result<String, String> {
    let len = len.clamp(12, 128);
    let alphabet = CLASSES.concat().into_bytes();
    // Bytes past the last full round of the alphabet would make its first characters likelier.
    let fair = 256 - 256 % alphabet.len();
    // Starting over when a class is missing keeps every valid password equally likely.
    loop {
        let mut picked = Secret(Vec::with_capacity(len));
        while picked.0.len() < len {
            let mut bytes = random::<64>()?;
            let left = len - picked.0.len();
            picked.0.extend(bytes.iter().map(|&b| b as usize).filter(|&b| b < fair).take(left).map(|b| alphabet[b % alphabet.len()]));
            wipe(&mut bytes);
        }
        if CLASSES.iter().all(|c| picked.0.iter().any(|b| c.as_bytes().contains(b))) {
            return Ok(picked.text()?.into());
        }
    }
}

pub fn command(args: &[String]) -> Result<String, String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["status"] if exists() => Ok(format!("The password vault is set up in {}.", path().display())),
        ["status"] => Ok("There is no password vault yet. Run holdfast vault create.".into()),
        ["generate"] => generate_password(20),
        ["generate", len] => generate_password(len.parse().map_err(|_| "the length must be a number")?),
        ["create"] => {
            if exists() {
                return Err("there already is a password vault".into());
            }
            let master = master()?;
            if at_keyboard() && std::env::var_os(MASTER_VARIABLE).is_none() && ask("Type it again: ")?.0 != master.0 {
                return Err("the two passphrases differ".into());
            }
            create(master.text()?)?;
            Ok("The password vault is ready. Nobody can recover it if you forget the master passphrase.".into())
        }
        ["list"] => {
            let data = unlock(master()?.text()?)?;
            if data.entries.is_empty() {
                return Ok("The password vault is empty.".into());
            }
            Ok(data.entries.iter().map(|e| format!("{}  {}  {}", e.title, e.username, e.url)).collect::<Vec<_>>().join("\n"))
        }
        ["add", title, username] => add(title, username, ""),
        ["add", title, username, url] => add(title, username, url),
        _ => Err(USAGE.into()),
    }
}

fn add(title: &str, username: &str, url: &str) -> Result<String, String> {
    let master = master()?;
    let _ = unlock(master.text()?)?;
    let typed = ask("Password to store (leave empty to generate one): ")?;
    let made = typed.0.is_empty();
    let password = if made { generate_password(20)? } else { typed.text()?.into() };
    let message = if made { format!("Saved {title} with this new password: {password}") } else { format!("Saved {title}.") };
    let entry = Entry {
        id: new_id()?,
        title: title.into(),
        username: username.into(),
        password,
        url: url.into(),
        notes: String::new(),
        updated: store::now(),
    };
    add_entry(master.text()?, entry)?;
    Ok(message)
}

/// Never an argument: other programs can read the command line.
fn master() -> Result<Secret, String> {
    match std::env::var(MASTER_VARIABLE) {
        Ok(text) => Ok(Secret(text.into_bytes())),
        Err(_) => ask("Master passphrase: "),
    }
}

fn at_keyboard() -> bool {
    let input = io::stdin();
    input.as_raw_handle().is_null() || input.is_terminal()
}

/// One line, typed by the user or read from whatever is piped in.
fn ask(text: &str) -> Result<Secret, String> {
    if at_keyboard() {
        return prompt(text).map_err(|e| format!("could not ask for the passphrase: {e}"));
    }
    let mut line = String::new();
    let read = io::stdin().read_line(&mut line);
    let mut line = Secret(line.into_bytes());
    // Not the same as an empty line, which asks for a generated password.
    if read.map_err(|e| e.to_string())? == 0 {
        return Err("the input ended before everything was answered".into());
    }
    while line.0.last().is_some_and(|b| b"\r\n".contains(b)) {
        line.0.pop();
    }
    Ok(line)
}

/// Asks in a window of its own. Terminals do not wait for a windowed .exe, so in theirs the shell would
/// take part of what is typed, show it and keep it in its history.
fn prompt(text: &str) -> io::Result<Secret> {
    let check = |ok| if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) };
    unsafe { FreeConsole() };
    let answer = check(unsafe { AllocConsole() }).and_then(|_| {
        let open = |name| OpenOptions::new().read(true).write(true).open(name);
        let (input, mut output) = (open("CONIN$")?, open("CONOUT$")?);
        let (mut typed, mut len) = ([0u16; 1024], 0);
        // SAFETY: the handle is open, and the buffer is as long as stated.
        let read = unsafe {
            // Without the echo flag, so nothing typed is shown.
            check(SetConsoleMode(input.as_raw_handle(), ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT))?;
            output.write_all(text.as_bytes())?;
            check(ReadConsoleW(input.as_raw_handle(), typed.as_mut_ptr() as _, typed.len() as u32, &mut len, std::ptr::null()))
        };
        let line = String::from_utf16(&typed[..len as usize]).map(|s| Secret(s.into_bytes()));
        // SAFETY: the same array, seen as bytes.
        wipe(unsafe { std::slice::from_raw_parts_mut(typed.as_mut_ptr() as *mut u8, size_of_val(&typed)) });
        read?;
        let mut line = line.map_err(io::Error::other)?;
        if !line.0.ends_with(b"\r\n") {
            return Err(io::Error::other("nothing usable was typed"));
        }
        line.0.truncate(line.0.len() - 2);
        Ok(line)
    });
    // Back to the terminal that started Holdfast, for the result.
    unsafe {
        FreeConsole();
        AttachConsole(ATTACH_PARENT_PROCESS);
    }
    answer
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASTER: &str = "correct horse battery";
    const FAST: u64 = 10;

    fn sample() -> VaultData {
        let entry = Entry {
            id: "1".into(),
            title: "Bank".into(),
            username: "sam".into(),
            password: "pässword \"quoted\" \u{1}".into(),
            url: "https://bank.example".into(),
            notes: "PIN 4821".into(),
            updated: 7,
        };
        VaultData { entries: vec![entry] }
    }

    fn json(data: &VaultData) -> String {
        serde_json::to_string(data).unwrap()
    }

    /// Published vectors: RFC 7914 style PBKDF2-HMAC-SHA256, and test case 14 of the GCM specification.
    #[test]
    fn matches_published_test_vectors() {
        let key = derive("password", b"salt", 4096).unwrap();
        assert_eq!(store::hex(&key.0), "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");
        let (mut tag, mut out) = ([0; TAG], [0; 16]);
        assert!(crypt(true, &Secret(vec![0; 32]), &[0; NONCE], &[], &mut tag, &[0; 16], &mut out).unwrap());
        assert_eq!(store::hex(&out), "cea7403d4d606b6e074ec5d3baf39d18");
        assert_eq!(store::hex(&tag), "d0d1c8a799996bf0265b98b5d48ab919");
    }

    #[test]
    fn round_trip_hides_everything_and_never_reuses_salt_or_nonce() {
        let (a, b) = (seal(MASTER, &sample(), FAST).unwrap(), seal(MASTER, &sample(), FAST).unwrap());
        assert_eq!(json(&open(MASTER, &a, FAST).unwrap()), json(&sample()));
        assert!(!a.windows(4).any(|w| w == b"Bank" || w == b"4821"));
        let nonce = MAGIC.len() + SALT;
        assert_ne!(a[MAGIC.len()..nonce], b[MAGIC.len()..nonce]);
        assert_ne!(a[nonce..HEADER], b[nonce..HEADER]);
    }

    #[test]
    fn any_changed_byte_or_missing_end_is_refused() {
        let good = seal(MASTER, &sample(), FAST).unwrap();
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 1;
            assert!(open(MASTER, &bad, FAST).is_err(), "byte {i}");
            assert!(open(MASTER, &good[..i], FAST).is_err(), "cut at {i}");
        }
        // The header is covered by the tag itself, not only through the key and nonce it holds.
        let (key, nonce, mut tag, mut out) = (Secret(vec![7; 32]), [1; NONCE], [0; TAG], [0; 4]);
        assert!(crypt(true, &key, &nonce, b"one", &mut tag, b"data", &mut out).unwrap());
        let mut back = [0; 4];
        assert!(crypt(false, &key, &nonce, b"one", &mut tag, &out, &mut back).unwrap() && &back == b"data");
        assert!(!crypt(false, &key, &nonce, b"two", &mut tag, &out, &mut back).unwrap());
    }

    #[test]
    fn a_vault_is_never_replaced_or_rekeyed_by_mistake() {
        let root = std::env::temp_dir().join(format!("holdfast-vault-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("vault.hfv");
        assert!(unlock_at(&path, MASTER, FAST).is_err());
        assert!(create_at(&path, "too short", FAST).is_err() && !path.exists());
        create_at(&path, MASTER, FAST).unwrap();
        save_at(&path, MASTER, &sample(), FAST).unwrap();
        let before = fs::read(&path).unwrap();

        let wrong = "wrong horse battery";
        let errors = [
            create_at(&path, MASTER, FAST).unwrap_err(),
            save_at(&path, wrong, &VaultData::default(), FAST).unwrap_err(),
            unlock_at(&path, wrong, FAST).err().unwrap(),
        ];
        for e in errors {
            assert!(![wrong, MASTER, "4821", "quoted"].iter().any(|s| e.contains(s)), "{e}");
        }
        assert_eq!(fs::read(&path).unwrap(), before);

        save_at(&path, MASTER, &sample(), FAST).unwrap();
        assert_ne!(fs::read(&path).unwrap()[MAGIC.len()..HEADER], before[MAGIC.len()..HEADER], "fresh salt and nonce");
        assert_eq!(json(&unlock_at(&path, MASTER, FAST).unwrap()), json(&sample()));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn generated_passwords_have_the_length_and_every_class() {
        for (asked, len) in [(0, 12), (12, 12), (20, 20), (128, 128), (9999, 128)] {
            for _ in 0..50 {
                let p = generate_password(asked).unwrap();
                assert_eq!(p.len(), len);
                assert!(CLASSES.iter().all(|c| p.contains(|x| c.contains(x))), "{p}");
            }
        }
        assert_ne!(generate_password(20).unwrap(), generate_password(20).unwrap());
    }

    #[test]
    fn wiping_clears_every_byte() {
        let mut bytes = *b"secret";
        wipe(&mut bytes);
        assert_eq!(bytes, [0; 6]);
    }

    #[test]
    fn atomic_add_and_delete_prevent_ambiguous_removal_and_preserve_entries() {
        let dir = std::env::temp_dir().join(format!("hf-vault-tx-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("vault.hfv");
        create_at(&file, MASTER, FAST).unwrap();

        let make = |id: &str, title: &str| Entry {
            id: id.into(),
            title: title.into(),
            username: "u".into(),
            password: "p".into(),
            url: String::new(),
            notes: String::new(),
            updated: 1,
        };
        let d1 = add_entry_at(&file, MASTER, make("id-1", "First"), FAST).unwrap();
        let d2 = add_entry_at(&file, MASTER, make("id-1", "Second"), FAST).unwrap();
        assert_eq!(d1.entries.len(), 1);
        assert_eq!(d2.entries.len(), 2);
        assert_ne!(d2.entries[0].id, d2.entries[1].id);
        assert_eq!(d2.entries[1].id.len(), 32);

        let after_del = delete_entry_at(&file, MASTER, &d2.entries[0].id, FAST).unwrap();
        assert_eq!(after_del.entries.len(), 1);
        assert_eq!(after_del.entries[0].title, "Second");
        assert!(delete_entry_at(&file, MASTER, "missing", FAST).is_err());

        let dup = VaultData { entries: vec![make("dup", "A"), make("dup", "B")] };
        save_at(&file, MASTER, &dup, FAST).unwrap();
        assert!(delete_entry_at(&file, MASTER, "dup", FAST).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
