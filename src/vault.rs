//! Passwords kept on this PC in one encrypted file. Version 2, in file order:
//!
//! | bytes | what |
//! |---|---|
//! | 8 + 16 + 12 | magic, salt, nonce |
//! | 1184 + 1088 | ML-KEM-768 public key and ciphertext |
//! | 32 + 32 | X25519 public key and one-time public key |
//! | 96 + 16 | X25519 private key and ML-KEM seed, sealed with a key made from the passphrase |
//! | 32 + 16 | data key, sealed with a key made from both shared secrets and the passphrase |
//! | rest + 16 | the entries as JSON, sealed with the data key |
//!
//! Every seal is AES-256-GCM and also covers all bytes before it. Each save makes all keys anew, so each key encrypts
//! once and they can share the nonce. The passphrase is part of the second key because the public keys sit in the
//! same file: without it, breaking both key exchanges would open the vault without the passphrase.
//! The private keys are in the file too, so the passphrase alone still opens everything: against a guessed or leaked
//! passphrase version 2 is no stronger than version 1, whose AES-256 was not open to a known quantum attack either.
//! Version 1 had only the header and the entries, sealed with the passphrase key. It is still read, never written.
use crate::store;
use ml_kem::{Decapsulate, Encapsulate, KeyExport, ml_kem_768};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, IsTerminal, Write};
use std::ops::Range;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{Ordering, compiler_fence};
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::Cryptography::*;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_TYPE_DISK, FILE_TYPE_PIPE, FileNameInfo, GetFileInformationByHandleEx, GetFileType,
};
use windows_sys::Win32::System::Console::*;
use x25519_dalek::{PublicKey, StaticSecret};

/// The version digit also stands for the iteration count, so a tampered file cannot choose a weaker or endless one.
const MAGIC: &[u8; 8] = b"HFVAULT2";
const MAGIC_V1: &[u8; 8] = b"HFVAULT1";
const ITERATIONS: u64 = 600_000;
const SALT: usize = 16;
const NONCE: usize = 12;
const TAG: usize = 16;
const HEADER: usize = MAGIC.len() + SALT + NONCE;
const KEY: usize = 32;
const KEM_PUBLIC: usize = 1184;
const KEM_CIPHERTEXT: usize = 1088;
const KEM_SEED: usize = 64;
/// Where the sealed private keys, the sealed data key and the sealed entries of a version 2 file start.
const PRIVATE_AT: usize = HEADER + KEM_PUBLIC + KEM_CIPHERTEXT + 2 * KEY;
const DATA_KEY_AT: usize = PRIVATE_AT + KEY + KEM_SEED + TAG;
const DATA_AT: usize = DATA_KEY_AT + KEY + TAG;
const DAMAGED: &str = "the vault file is damaged or not a Holdfast vault";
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
pub(crate) struct Secret(pub(crate) Vec<u8>);

impl Drop for Secret {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

impl Secret {
    pub(crate) fn text(&self) -> Result<&str, String> {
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
    let pass = derive(master, &file[MAGIC.len()..][..SALT], iterations)?;

    let private = random_secret(KEY + KEM_SEED)?;
    let (x_private, kem_private) = private_keys(&private)?;
    let one_time = StaticSecret::from(<[u8; KEY]>::try_from(&random_secret(KEY)?.0[..]).unwrap());
    let x_public = PublicKey::from(&x_private);
    let (kem_ciphertext, mut kem_shared) = kem_private.encapsulation_key().encapsulate();
    let wrap = wrap_key(&pass, &kem_shared, one_time.diffie_hellman(&x_public).as_bytes());
    wipe(&mut kem_shared);
    let wrap = wrap?;
    file.extend_from_slice(&kem_private.encapsulation_key().to_bytes());
    file.extend_from_slice(&kem_ciphertext);
    file.extend(x_public.as_bytes());
    file.extend(PublicKey::from(&one_time).as_bytes());
    append_sealed(&mut file, &mac(&pass, &[b"private keys"])?, &private.0)?;

    let data_key = random_secret(KEY)?;
    append_sealed(&mut file, &wrap, &data_key.0)?;
    append_sealed(&mut file, &data_key, &plain.0)?;
    Ok(file)
}

fn open(master: &str, file: &[u8], iterations: u64) -> Result<VaultData, String> {
    let start = match file.get(..MAGIC.len()) {
        Some(m) if m == MAGIC => DATA_AT,
        Some(m) if m == MAGIC_V1 => HEADER,
        _ => return Err(DAMAGED.into()),
    };
    if file.len() < start + TAG {
        return Err(DAMAGED.into());
    }
    let mut key = derive(master, &file[MAGIC.len()..][..SALT], iterations)?;
    if start == DATA_AT {
        key = data_key(&key, file)?;
    }
    let plain = unseal(file, start..file.len(), &key)?;
    // The parser's own message could quote what it read.
    serde_json::from_slice(&plain.0).map_err(|_| "the vault holds data this version cannot read".into())
}

/// The key of a version 2 file's entries. `file` must reach past `DATA_AT`.
fn data_key(pass: &Secret, file: &[u8]) -> Result<Secret, String> {
    let private = unseal(file, PRIVATE_AT..DATA_KEY_AT, &mac(pass, &[b"private keys"])?)?;
    let (x_private, kem_private) = private_keys(&private)?;
    let kem_ciphertext = file[HEADER + KEM_PUBLIC..][..KEM_CIPHERTEXT].try_into().map_err(|_| DAMAGED)?;
    let one_time: [u8; KEY] = file[PRIVATE_AT - KEY..PRIVATE_AT].try_into().unwrap();
    // A wrong ciphertext gives a random secret instead of an error, and the seal below then refuses it.
    let mut kem_shared = kem_private.decapsulate(&kem_ciphertext);
    let wrap = wrap_key(pass, &kem_shared, x_private.diffie_hellman(&PublicKey::from(one_time)).as_bytes());
    wipe(&mut kem_shared);
    unseal(file, DATA_KEY_AT..DATA_AT, &wrap?)
}

fn private_keys(private: &Secret) -> Result<(StaticSecret, ml_kem_768::DecapsulationKey), String> {
    let (x, seed) = private.0.split_at(KEY);
    let mut x: [u8; KEY] = x.try_into().map_err(|_| DAMAGED)?;
    let mut seed: ml_kem::Seed = seed.try_into().map_err(|_| DAMAGED)?;
    let keys = (StaticSecret::from(x), ml_kem_768::DecapsulationKey::from_seed(seed));
    wipe(&mut x);
    wipe(&mut seed);
    Ok(keys)
}

/// Never weaker than the passphrase key alone, even if both key exchanges are broken.
fn wrap_key(pass: &Secret, kem_shared: &[u8], x_shared: &[u8]) -> Result<Secret, String> {
    mac(pass, &[b"data key", kem_shared, x_shared])
}

/// HMAC-SHA256 of the joined parts. Callers keep every part but the first at a fixed length.
fn mac(key: &Secret, parts: &[&[u8]]) -> Result<Secret, String> {
    let (input, mut out) = (Secret(parts.concat()), Secret(vec![0; KEY]));
    // SAFETY: every pointer comes with the length of the buffer it points into.
    let status = unsafe {
        BCryptHash(
            BCRYPT_HMAC_SHA256_ALG_HANDLE,
            key.0.as_ptr(), size(&key.0)?,
            input.0.as_ptr(), size(&input.0)?,
            out.0.as_mut_ptr(), KEY as u32,
        )
    };
    if status == 0 { Ok(out) } else { Err(format!("Windows could not derive a vault key ({status:#x})")) }
}

/// Encrypts `plain` onto the end of the file, bound to everything already in it.
fn append_sealed(file: &mut Vec<u8>, key: &Secret, plain: &[u8]) -> Result<(), String> {
    let start = file.len();
    file.resize(start + plain.len(), 0);
    let (before, sealed) = file.split_at_mut(start);
    let mut tag = [0; TAG];
    if !crypt(true, key, &before[HEADER - NONCE..HEADER], before, &mut tag, plain, sealed)? {
        return Err("Windows could not encrypt the vault".into());
    }
    file.extend(tag);
    Ok(())
}

/// Reverses `append_sealed`. `part` includes the tag.
fn unseal(file: &[u8], part: Range<usize>, key: &Secret) -> Result<Secret, String> {
    let (before, sealed) = (&file[..part.start], &file[part.start..part.end - TAG]);
    let mut tag = file[part.end - TAG..part.end].try_into().unwrap();
    let mut plain = Secret(vec![0; sealed.len()]);
    if !crypt(false, key, &before[HEADER - NONCE..HEADER], before, &mut tag, sealed, &mut plain.0)? {
        return Err("wrong master passphrase, or the vault file is damaged".into());
    }
    Ok(plain)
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
    fill_random(&mut bytes)?;
    Ok(bytes)
}

fn random_secret(len: usize) -> Result<Secret, String> {
    let mut secret = Secret(vec![0; len]);
    fill_random(&mut secret.0)?;
    Ok(secret)
}

fn fill_random(bytes: &mut [u8]) -> Result<(), String> {
    // SAFETY: the pointer and length describe the slice.
    let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), bytes.as_mut_ptr(), size(bytes)?, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status == 0 { Ok(()) } else { Err(format!("Windows could not supply random data ({status:#x})")) }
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

#[derive(Debug)]
enum ConsoleReadError {
    NoConsole,
    Input(io::Error),
}

struct ConsoleModeGuard {
    handle: HANDLE,
    prev: u32,
}

impl Drop for ConsoleModeGuard {
    fn drop(&mut self) {
        // SAFETY: handle stays open for the lifetime of this guard.
        unsafe { SetConsoleMode(self.handle, self.prev) };
    }
}

/// Recognizes MSYS2 / Git Bash / Cygwin mintty PTY pipes while rejecting ordinary shell pipes
/// (such as `echo pass | holdfast`), which do not have `-pty<n>-from-master`.
fn is_mintty_pty_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let has_prefix = lower.contains("msys-") || lower.contains("cygwin-");
    let Some(after_pty) = lower.split("-pty").nth(1) else { return false };
    let rest = after_pty.trim_start_matches(|c: char| c.is_ascii_digit());
    has_prefix && rest.len() < after_pty.len() && rest.starts_with("-from-master")
}

fn pipe_name(handle: HANDLE) -> Option<String> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return None;
    }
    // SAFETY: handle is a valid non-null OS handle (standard input).
    if unsafe { GetFileType(handle) } != FILE_TYPE_PIPE {
        return None;
    }
    // u32 alignment satisfies FILE_NAME_INFO { FileNameLength: u32, FileName: [u16; ..] }.
    let mut buf = [0u32; 256];
    // SAFETY: buf is properly aligned and its byte length matches the passed size.
    let ok = unsafe {
        GetFileInformationByHandleEx(handle, FileNameInfo, buf.as_mut_ptr() as _, size_of_val(&buf) as u32)
    };
    if ok == 0 {
        return None;
    }
    let byte_len = buf[0] as usize;
    let max_bytes = size_of_val(&buf) - size_of::<u32>();
    if byte_len == 0 || byte_len > max_bytes || byte_len & 1 != 0 {
        return None;
    }
    // SAFETY: buf[1..] is initialized memory within buf, containing byte_len/2 UTF-16 code units.
    let units = unsafe { std::slice::from_raw_parts(buf.as_ptr().add(1) as *const u16, byte_len / 2) };
    Some(String::from_utf16_lossy(units))
}

/// Decided once, before the first prompt: `prompt` swaps consoles, after which standard input no longer looks like a
/// keyboard. Asking again made every second prompt fail and skipped "Type it again" for a new vault.
fn at_keyboard() -> bool {
    static KEYBOARD: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *KEYBOARD.get_or_init(|| {
        let input = io::stdin();
        let handle = input.as_raw_handle();
        handle.is_null()
            || handle == INVALID_HANDLE_VALUE
            || input.is_terminal()
            || pipe_name(handle).is_some_and(|name| is_mintty_pty_name(&name))
    })
}

/// A small secret sealed under a passphrase, in the vault's own format but marked with `magic`. Holds the release
/// signing key, so it gets the same key stretching and authenticated encryption as the vault.
pub(crate) fn seal_small(magic: &[u8; 8], master: &str, plain: &[u8]) -> Result<Vec<u8>, String> {
    let (salt, nonce) = (random::<SALT>()?, random::<NONCE>()?);
    let mut file = [magic.as_slice(), &salt, &nonce].concat();
    append_sealed(&mut file, &derive(master, &salt, ITERATIONS)?, plain)?;
    Ok(file)
}

/// Reverses `seal_small`. A wrong passphrase and an altered file give the same error.
pub(crate) fn open_small(magic: &[u8; 8], master: &str, file: &[u8]) -> Result<Secret, String> {
    if file.len() < HEADER + TAG || &file[..MAGIC.len()] != magic {
        return Err("that is not a Holdfast key file".into());
    }
    let key = derive(master, &file[MAGIC.len()..MAGIC.len() + SALT], ITERATIONS)?;
    unseal(file, HEADER..file.len(), &key).map_err(|_| "wrong passphrase, or the key file is damaged".into())
}

pub(crate) fn random_key() -> Result<Secret, String> {
    random_secret(KEY)
}

/// A passphrase typed at a hidden prompt, or read from standard input when that is not a keyboard.
pub(crate) fn ask_passphrase(text: &str) -> Result<Secret, String> {
    ask(text)
}

/// One line, typed by the user or read from whatever is piped in.
fn ask(text: &str) -> Result<Secret, String> {
    ask_with(at_keyboard(), prompt, || read_plain_line(&mut io::stdin().lock()), text)
}

fn ask_with(
    interactive: bool,
    console_read: impl FnOnce(&str) -> Result<Secret, ConsoleReadError>,
    fallback: impl FnOnce() -> Result<Secret, String>,
    text: &str,
) -> Result<Secret, String> {
    if interactive {
        return match console_read(text) {
            Ok(secret) => Ok(secret),
            Err(ConsoleReadError::NoConsole) => {
                Err("could not ask for the passphrase: no hidden console is available".into())
            }
            Err(ConsoleReadError::Input(e)) => Err(format!("could not ask for the passphrase: {e}")),
        };
    }
    fallback()
}

fn read_plain_line(reader: &mut impl BufRead) -> Result<Secret, String> {
    let mut line = String::new();
    let read = reader.read_line(&mut line);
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

fn read_console_line(input: HANDLE, output: impl Write, text: &str) -> Result<Secret, ConsoleReadError> {
    read_console_line_with(
        input,
        output,
        text,
        |h| {
            let mut prev_mode = 0u32;
            // SAFETY: GetConsoleMode validates that h is a real console handle.
            (unsafe { GetConsoleMode(h, &mut prev_mode) } != 0).then_some(prev_mode)
        },
        |h, mode| {
            // SAFETY: h is verified to be a console input handle.
            if unsafe { SetConsoleMode(h, mode) } != 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
        },
    )
}

fn read_console_line_with(
    input: HANDLE,
    mut output: impl Write,
    text: &str,
    get_mode: impl FnOnce(HANDLE) -> Option<u32>,
    set_mode: impl FnOnce(HANDLE, u32) -> io::Result<()>,
) -> Result<Secret, ConsoleReadError> {
    let Some(prev_mode) = get_mode(input) else {
        return Err(ConsoleReadError::NoConsole);
    };
    let mode = (prev_mode | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) & !ENABLE_ECHO_INPUT;
    set_mode(input, mode).map_err(ConsoleReadError::Input)?;
    let _restore_mode = ConsoleModeGuard { handle: input, prev: prev_mode };

    output.write_all(text.as_bytes()).map_err(ConsoleReadError::Input)?;
    output.flush().map_err(ConsoleReadError::Input)?;

    let (mut typed, mut len) = ([0u16; 1024], 0u32);
    // SAFETY: input is open and typed has room for 1024 UTF-16 code units.
    let ok = unsafe { ReadConsoleW(input, typed.as_mut_ptr() as _, typed.len() as u32, &mut len, std::ptr::null()) };
    let err = (ok == 0).then(io::Error::last_os_error);
    let line = String::from_utf16(&typed[..len as usize]).map(|s| Secret(s.into_bytes()));
    // SAFETY: typed is local initialized memory seen as bytes for volatile zeroing.
    wipe(unsafe { std::slice::from_raw_parts_mut(typed.as_mut_ptr() as *mut u8, size_of_val(&typed)) });
    let _ = output.write_all(b"\r\n");
    let _ = output.flush();
    if let Some(e) = err {
        return Err(ConsoleReadError::Input(e));
    }
    let mut line = line.map_err(|e| ConsoleReadError::Input(io::Error::other(e)))?;
    if !line.0.ends_with(b"\r\n") && !line.0.ends_with(b"\n") {
        return Err(ConsoleReadError::Input(io::Error::other("nothing usable was typed")));
    }
    while line.0.last().is_some_and(|b| b"\r\n".contains(b)) {
        line.0.pop();
    }
    Ok(line)
}

/// Restores only non-console standard handles (pipe/file); console handles belong to the detached console.
// Residual risk: if parent AttachConsole fails, non-redirected console stdio stays detached and SetStdHandle errors are ignored.
fn should_restore_std_handle(handle: HANDLE, file_type: u32) -> bool {
    !handle.is_null()
        && handle != INVALID_HANDLE_VALUE
        && (file_type == FILE_TYPE_PIPE || file_type == FILE_TYPE_DISK)
}

/// Asks in a console window of its own with echo turned off.
/// Windowed `.exe` processes are not waited on by cmd/PowerShell, and Git Bash's mintty exposes stdin as
/// a PTY pipe that echoes keystrokes if read plainly; using a dedicated console hides input in all of them
/// while saving and restoring non-console standard handles (such as mintty's output pipes).
fn prompt(text: &str) -> Result<Secret, ConsoleReadError> {
    let std_ids = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE];
    let saved: [(u32, HANDLE, u32); 3] = std_ids.map(|id| {
        // SAFETY: querying standard handles is always safe.
        let h = unsafe { GetStdHandle(id) };
        let ty = if h.is_null() || h == INVALID_HANDLE_VALUE { 0 } else { unsafe { GetFileType(h) } };
        (id, h, ty)
    });

    // SAFETY: FreeConsole and AllocConsole manage this process's console attachment.
    unsafe { FreeConsole() };
    let allocated = unsafe { AllocConsole() } != 0;
    let mut answer = if allocated {
        let open = |name| OpenOptions::new().read(true).write(true).open(name);
        match (open("CONIN$"), open("CONOUT$")) {
            (Ok(input), Ok(output)) => read_console_line(input.as_raw_handle(), output, text),
            (Err(_), _) | (_, Err(_)) => Err(ConsoleReadError::NoConsole),
        }
    } else {
        Err(ConsoleReadError::NoConsole)
    };

    // Back to the parent console (if any), restoring redirected/mintty pipe handles that AllocConsole overwrote.
    let reattached = unsafe {
        if allocated {
            FreeConsole();
        }
        let ok = AttachConsole(ATTACH_PARENT_PROCESS) != 0;
        for (id, h, ty) in saved {
            if should_restore_std_handle(h, ty) {
                SetStdHandle(id, h);
            }
        }
        ok
    };

    // If a dedicated console could not be allocated (e.g. headless ConPTY), still try hiding on an attached console.
    if matches!(answer, Err(ConsoleReadError::NoConsole)) && reattached && io::stdin().is_terminal() {
        answer = read_console_line(io::stdin().as_raw_handle(), io::stderr(), text);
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

    #[test]
    fn mintty_pty_pipes_are_recognized_without_catching_ordinary_pipes() {
        assert!(is_mintty_pty_name(r"\msys-1888ae32e00d56aa-pty0-from-master"));
        assert!(is_mintty_pty_name(r"\cygwin-e022582115c10879-pty12-from-master"));
        assert!(is_mintty_pty_name(r"\Device\NamedPipe\MSYS-abcd-PTY3-from-master"));
        assert!(!is_mintty_pty_name(r"\msys-1888ae32e00d56aa-1234-pipe-0x1"));
        assert!(!is_mintty_pty_name(r"\Win32Pipes.00001234.00000001"));
        assert!(!is_mintty_pty_name(r"\msys-1888ae32e00d56aa-pty-from-master"));
        assert!(!is_mintty_pty_name(""));
    }

    #[test]
    fn hidden_console_read_falls_back_only_when_no_console_is_attached() {
        // 1. Interactive console success uses hidden reader and never calls plain fallback.
        let mut fallback_called = false;
        let got = ask_with(
            true,
            |_| Ok(Secret(b"hidden-pass".to_vec())),
            || {
                fallback_called = true;
                read_plain_line(&mut io::Cursor::new(b"plain-pass\r\n"))
            },
            "Master: ",
        )
        .unwrap();
        assert_eq!(got.text().unwrap(), "hidden-pass");
        assert!(!fallback_called);

        // 2. Interactive with no console attached fails closed instead of falling back to visible stdin.
        let mut no_console_fallback_called = false;
        let err = ask_with(
            true,
            |_| Err(ConsoleReadError::NoConsole),
            || {
                no_console_fallback_called = true;
                read_plain_line(&mut io::Cursor::new(b"fallback-pass\r\n"))
            },
            "Master: ",
        )
        .err()
        .unwrap();
        assert!(!no_console_fallback_called, "interactive NoConsole must not call plain fallback");
        assert!(err.contains("passphrase"), "{err}");

        // 3. Interactive console input failure does not silently fall back to echoing plain read.
        let err = ask_with(
            true,
            |_| Err(ConsoleReadError::Input(io::Error::other("aborted"))),
            || read_plain_line(&mut io::Cursor::new(b"should-not-read\n")),
            "Master: ",
        )
        .err()
        .unwrap();
        assert!(err.contains("aborted"));

        // 4. Non-interactive piped input skips console path and trims line endings; EOF is an error.
        let piped = ask_with(
            false,
            |_| panic!("console read must not run for piped stdin"),
            || read_plain_line(&mut io::Cursor::new(b"piped-pass\n")),
            "Master: ",
        )
        .unwrap();
        assert_eq!(piped.text().unwrap(), "piped-pass");
        assert!(read_plain_line(&mut io::Cursor::new(b"")).is_err());

        // 5. read_console_line reports NoConsole on a non-console OS file handle (cannot drive ReadConsoleW without a real console).
        let probe = std::env::temp_dir().join(format!("hf-console-probe-{}.tmp", std::process::id()));
        let f = OpenOptions::new().read(true).write(true).create(true).truncate(true).open(&probe).unwrap();
        let mut sink = Vec::new();
        assert!(matches!(read_console_line(f.as_raw_handle(), &mut sink, "Pass: "), Err(ConsoleReadError::NoConsole)));
        drop(f);
        let _ = fs::remove_file(&probe);
    }

    #[test]
    fn interactive_echo_off_failure_fails_closed_without_visible_fallback() {
        let mut sink = Vec::new();
        let res = read_console_line_with(
            1usize as HANDLE,
            &mut sink,
            "Master: ",
            |_| Some(ENABLE_ECHO_INPUT),
            |_, _| Err(io::Error::other("echo-off denied")),
        );
        assert!(matches!(res, Err(ConsoleReadError::Input(_))), "echo-off failure on a TTY must return Input error");
        assert!(sink.is_empty(), "prompt must not be written when echo-off failed");

        let mut fallback_called = false;
        let err = ask_with(
            true,
            |text| {
                let mut out = Vec::new();
                read_console_line_with(
                    1usize as HANDLE,
                    &mut out,
                    text,
                    |_| Some(ENABLE_ECHO_INPUT),
                    |_, _| Err(io::Error::other("echo-off denied")),
                )
            },
            || {
                fallback_called = true;
                read_plain_line(&mut io::Cursor::new(b"visible-pass\r\n"))
            },
            "Master: ",
        )
        .err()
        .unwrap();
        assert!(!fallback_called);
        assert!(err.contains("echo-off denied"), "{err}");
    }

    #[test]
    fn failed_parent_reattach_skips_detached_console_handles() {
        use windows_sys::Win32::Storage::FileSystem::FILE_TYPE_CHAR;
        let valid = 1usize as HANDLE;
        // Only pipe/file handles may be restored; console handles belong to the detached console.
        assert!(should_restore_std_handle(valid, FILE_TYPE_PIPE));
        assert!(should_restore_std_handle(valid, FILE_TYPE_DISK));
        assert!(!should_restore_std_handle(valid, FILE_TYPE_CHAR));
        assert!(!should_restore_std_handle(valid, 0));
        assert!(!should_restore_std_handle(std::ptr::null_mut(), FILE_TYPE_PIPE));
        assert!(!should_restore_std_handle(INVALID_HANDLE_VALUE, FILE_TYPE_DISK));
    }

    /// `sample()` sealed by the last version that wrote HFVAULT1, so reading old files is not only tested against ourselves.
    const V1_FILE: &str = "48465641554c543123310b8e35f6d53aba5125ae386153e25965d5f5e066af844568ba3f3517d65f8bf96a0c5ea933db700d11e4d4cc7e822765ae0588fc0cfa8422a07f82e14cec9b70bd643a1901211a30144fa87f78220beb48eec1f9bd477133638dfb073160f8a64c257727d6bfe834525a53302a5c22095f5cc3921874576972da2cc91bad70267061b84adbbb22f8cab368802d5a819bb45cd43e3d6c43c4883a5a8ed895496cc01896e3a46fb416a0040675ed12df520463fbfc6015dd7367ef1c8f0d7653ca375444e37222a3";

    /// The version 1 writer, kept for tests only: the passphrase key encrypts the data directly.
    fn seal_v1(data: &VaultData) -> Vec<u8> {
        let mut file = b"HFVAULT1".to_vec();
        file.extend(random::<{ SALT + NONCE }>().unwrap());
        let key = derive(MASTER, &file[8..8 + SALT], FAST).unwrap();
        let (plain, mut tag) = (json(data).into_bytes(), [0; TAG]);
        let mut sealed = vec![0; plain.len()];
        assert!(crypt(true, &key, &file[8 + SALT..], &file, &mut tag, &plain, &mut sealed).unwrap());
        [file, sealed, tag.to_vec()].concat()
    }

    fn test_vault(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("hf-vault-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("vault.hfv");
        (dir, file)
    }

    #[test]
    fn version_1_vaults_open_and_move_to_version_2_on_save() {
        let old: Vec<u8> = (0..V1_FILE.len()).step_by(2).map(|i| u8::from_str_radix(&V1_FILE[i..i + 2], 16).unwrap()).collect();
        let (dir, file) = test_vault("migrate");
        fs::write(&file, &old).unwrap();

        // Reading alone, or a mistyped passphrase, leaves the old file as it was.
        assert_eq!(json(&unlock_at(&file, MASTER, FAST).unwrap()), json(&sample()));
        assert!(unlock_at(&file, "wrong horse battery", FAST).is_err());
        assert!(delete_entry_at(&file, "wrong horse battery", "1", FAST).is_err());
        assert_eq!(fs::read(&file).unwrap(), old);

        let mut second = sample().entries.remove(0);
        second.id = "2".into();
        let saved = add_entry_at(&file, MASTER, second, FAST).unwrap();
        assert!(fs::read(&file).unwrap().starts_with(b"HFVAULT2"));
        assert_eq!(json(&unlock_at(&file, MASTER, FAST).unwrap()), json(&saved));
        assert_eq!(saved.entries.len(), 2);

        // Version 2 saves again as version 2, and the same data survives a trip through version 1 and back.
        let saved = delete_entry_at(&file, MASTER, "2", FAST).unwrap();
        assert!(fs::read(&file).unwrap().starts_with(b"HFVAULT2"));
        assert_eq!(json(&saved), json(&sample()));
        fs::write(&file, seal_v1(&saved)).unwrap();
        assert_eq!(json(&unlock_at(&file, MASTER, FAST).unwrap()), json(&sample()));
        save_at(&file, MASTER, &saved, FAST).unwrap();
        assert!(fs::read(&file).unwrap().starts_with(b"HFVAULT2"));
        assert_eq!(json(&unlock_at(&file, MASTER, FAST).unwrap()), json(&sample()));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn version_2_refuses_a_wrong_passphrase_and_stays_untouched() {
        let (dir, file) = test_vault("wrong");
        save_at(&file, MASTER, &sample(), FAST).unwrap();
        let before = fs::read(&file).unwrap();
        assert!(before.starts_with(b"HFVAULT2"));
        for wrong in ["", "wrong horse battery", "correct horse batterz", "correct horse battery "] {
            assert!(unlock_at(&file, wrong, FAST).is_err(), "{wrong:?}");
            assert!(add_entry_at(&file, wrong, sample().entries.remove(0), FAST).is_err(), "{wrong:?}");
            assert!(delete_entry_at(&file, wrong, "1", FAST).is_err(), "{wrong:?}");
        }
        assert_eq!(fs::read(&file).unwrap(), before);
        assert_eq!(json(&unlock_at(&file, MASTER, FAST).unwrap()), json(&sample()));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn version_2_with_replaced_key_material_or_data_fails_closed() {
        let (good, other) = (seal(MASTER, &sample(), FAST).unwrap(), seal(MASTER, &sample(), FAST).unwrap());
        assert!(good.starts_with(b"HFVAULT2"));
        let (dir, file) = test_vault("tamper");
        // Offsets written out, so moving a field without a new version number fails here.
        let parts = [
            ("salt", 8..24),
            ("nonce", 24..36),
            ("ML-KEM public key", 36..1220),
            ("ML-KEM ciphertext", 1220..2308),
            ("X25519 public key", 2308..2340),
            ("X25519 one-time key", 2340..2372),
            ("private keys", 2372..2484),
            ("data key", 2484..2532),
            ("data", 2532..good.len()),
        ];
        for (name, part) in parts {
            for with in [other[part.clone()].to_vec(), vec![0; part.len()]] {
                let mut bad = good.clone();
                bad[part.clone()].copy_from_slice(&with);
                fs::write(&file, &bad).unwrap();
                assert!(unlock_at(&file, MASTER, FAST).is_err(), "{name}");
                assert!(add_entry_at(&file, MASTER, sample().entries.remove(0), FAST).is_err(), "{name}");
                assert_eq!(fs::read(&file).unwrap(), bad, "{name}");
            }
        }
        // Calling it version 1 does not skip the key hierarchy.
        let mut downgraded = good.clone();
        downgraded[7] = b'1';
        assert!(open(MASTER, &downgraded, FAST).is_err());
        assert_eq!(json(&open(MASTER, &good, FAST).unwrap()), json(&sample()));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// RFC 4231 test case 2 for the HMAC. Then every input has to matter: a hybrid that ignores one is no hybrid.
    #[test]
    fn the_data_key_depends_on_both_key_exchanges_and_the_passphrase() {
        let hmac = mac(&Secret(b"Jefe".to_vec()), &[b"what do ya want ", b"for nothing?"]).unwrap();
        assert_eq!(store::hex(&hmac.0), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

        let key = |pass, kem, x| wrap_key(&Secret(vec![pass; KEY]), &[kem; KEY], &[x; KEY]).unwrap().0.clone();
        let base = key(1, 2, 3);
        assert_eq!(base, key(1, 2, 3));
        assert_ne!(base, key(9, 2, 3), "passphrase");
        assert_ne!(base, key(1, 9, 3), "ML-KEM");
        assert_ne!(base, key(1, 2, 9), "X25519");
    }
}
