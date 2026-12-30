//! Moves threats out of harm's way, reversibly. One vault file holds, after `MAGIC`: its own AES-256 key as protected by
//! Windows for this account, the encrypted details, and the encrypted content. Each of the first two has its length in
//! front. Older files hold a JSON line and the scrambled content, and are converted when they are listed.
use crate::engine::Finding;
use crate::store::{self, Hash};
use crate::win;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::Mutex;
use windows_sys::Win32::Security::Cryptography::*;
use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_GENERIC_READ};

const MAGIC: &[u8] = b"HFQUAR2\n";
const TAG: usize = 16;
/// Far more than the details or the protected key ever need, so a damaged length cannot ask for all memory.
const MAX_PART: usize = 1 << 20;

type Key = [u8; 32];

/// Each key encrypts exactly these two things once, so their numbers can serve as nonces.
#[derive(Clone, Copy)]
enum Part {
    Details = 1,
    Content = 2,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Item {
    pub path: PathBuf,
    pub threat: String,
    pub sha256: Hash,
    pub time: u64,
    // Older vault entries did not record this. Preserve their cleanup on restore.
    firewall_requested: Option<bool>,
    #[serde(skip)]
    pub id: String,
}

fn dir() -> PathBuf {
    let d = store::data_dir().join("quarantine");
    let _ = fs::create_dir_all(&d);
    d
}

/// How older versions stored content.
fn scramble(data: &mut [u8]) {
    data.iter_mut().for_each(|b| *b ^= 0xA7);
}

fn damaged() -> io::Error {
    io::Error::other("the stored copy is damaged")
}

/// AES-256-GCM in place. False when Windows refuses, which for decryption means altered data.
fn crypt(encrypt: bool, key: &Key, part: Part, tag: &mut [u8; TAG], data: &mut [u8]) -> io::Result<bool> {
    let len = u32::try_from(data.len()).map_err(|_| io::Error::other("the file is too large to quarantine"))?;
    let nonce = [part as u8; 12];
    let info = BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO {
        cbSize: size_of::<BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO>() as u32,
        dwInfoVersion: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION,
        pbNonce: nonce.as_ptr() as _,
        cbNonce: nonce.len() as u32,
        pbTag: tag.as_mut_ptr(),
        cbTag: TAG as u32,
        ..Default::default()
    };
    let (mut handle, mut done, buf) = (null_mut(), 0, data.as_mut_ptr());
    // SAFETY: every pointer comes with its length and outlives the calls. Windows allows input and output to be the
    // same buffer, and the key handle is used only when it was created.
    unsafe {
        if BCryptGenerateSymmetricKey(BCRYPT_AES_GCM_ALG_HANDLE, &mut handle, null_mut(), 0, key.as_ptr(), key.len() as u32, 0) != 0 {
            return Err(io::Error::other("Windows could not load the quarantine key"));
        }
        let work = if encrypt { BCryptEncrypt } else { BCryptDecrypt };
        let status = work(handle, buf, len, (&raw const info).cast(), null_mut(), 0, buf, len, &mut done, 0);
        BCryptDestroyKey(handle);
        Ok(status == 0 && done == len)
    }
}

/// A whole vault file in the current format.
fn seal(item: &Item, mut content: Vec<u8>) -> io::Result<Vec<u8>> {
    let mut key: Key = [0; 32];
    // SAFETY: the buffer has the length given.
    if unsafe { BCryptGenRandom(null_mut(), key.as_mut_ptr(), key.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) } != 0 {
        return Err(io::Error::other("Windows could not make a quarantine key"));
    }
    let mut details = serde_json::to_vec(item)?;
    let (mut details_tag, mut content_tag) = ([0; TAG], [0; TAG]);
    if !crypt(true, &key, Part::Details, &mut details_tag, &mut details)?
        || !crypt(true, &key, Part::Content, &mut content_tag, &mut content)?
    {
        return Err(io::Error::other("Windows could not encrypt the file"));
    }
    let wrapped = store::protect(&key)?;
    let mut vault = MAGIC.to_vec();
    for part in [&wrapped[..], &[&details_tag[..], &details].concat()] {
        if part.len() > MAX_PART {
            return Err(io::Error::other("the file's details are too long to store"));
        }
        vault.extend((part.len() as u32).to_le_bytes());
        vault.extend(part);
    }
    vault.extend(content_tag);
    vault.append(&mut content);
    Ok(vault)
}

fn unseal(key: &Key, part: Part, mut data: Vec<u8>) -> io::Result<Vec<u8>> {
    let mut tag = *data.first_chunk::<TAG>().ok_or_else(damaged)?;
    data.drain(..TAG);
    if crypt(false, key, part, &mut tag, &mut data)? { Ok(data) } else { Err(damaged()) }
}

fn read_part(r: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut len = [0; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_PART {
        return Err(damaged());
    }
    let mut part = vec![0; len];
    r.read_exact(&mut part)?;
    Ok(part)
}

/// The details, and the key for the content that follows. There is no key in a file from an older version.
fn read_details(r: &mut BufReader<File>) -> io::Result<(Item, Option<Key>)> {
    if !r.fill_buf()?.starts_with(MAGIC) {
        let mut line = Vec::new();
        r.take(MAX_PART as u64).read_until(b'\n', &mut line)?;
        return Ok((serde_json::from_slice(&line)?, None));
    }
    r.consume(MAGIC.len());
    let key: Key = store::unprotect(&read_part(r)?)?.try_into().map_err(|_| damaged())?;
    let details = unseal(&key, Part::Details, read_part(r)?)?;
    Ok((serde_json::from_slice(&details)?, Some(key)))
}

fn read_content(r: &mut BufReader<File>, key: Option<Key>) -> io::Result<Vec<u8>> {
    let mut data = Vec::new();
    r.read_to_end(&mut data)?;
    match key {
        Some(key) => unseal(&key, Part::Content, data),
        None => {
            scramble(&mut data);
            Ok(data)
        }
    }
}

/// Held while a file is converted or removed, so that converting cannot bring back one that was just removed.
fn lock(dir: &Path) -> io::Result<File> {
    let file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(dir.join("quarantine.lock"))?;
    file.lock()?;
    Ok(file)
}

fn remove(vault: &Path) -> io::Result<()> {
    let _lock = lock(vault.parent().unwrap())?;
    fs::remove_file(vault)
}

/// Replaces a file from an older version. A crash leaves either the old file or the new one.
fn convert(vault: &Path) -> io::Result<()> {
    let _lock = lock(vault.parent().unwrap())?;
    let mut r = BufReader::new(File::open(vault)?);
    let (item, key) = read_details(&mut r)?;
    if key.is_some() {
        return Ok(());
    }
    // Content that no longer matches its hash is kept as it is, and restoring it is refused as before.
    let content = read_content(&mut r, None)?;
    drop(r);
    store::write_atomic(vault, &seal(&item, content)?)
}

/// Once per file, because the list is read again and again.
fn warn(vault: &Path, problem: &str, e: &io::Error) {
    static WARNED: Mutex<Option<HashSet<PathBuf>>> = Mutex::new(None);
    let mut warned = WARNED.lock().unwrap_or_else(|e| e.into_inner());
    if e.kind() != io::ErrorKind::NotFound && warned.get_or_insert_default().insert(vault.into()) {
        store::log_event("warning", format!("Quarantined item {} {problem}: {e}", vault.display()));
    }
}

pub fn add(f: &Finding) -> io::Result<()> {
    add_with_firewall(f, false)
}

pub fn add_with_firewall(f: &Finding, firewall_requested: bool) -> io::Result<()> {
    // Readers and deletion are allowed but writers are not, so what is stored is exactly what is removed.
    const SHARE_READ_DELETE: u32 = 1 | 4;
    let mut held = OpenOptions::new()
        .access_mode(FILE_GENERIC_READ | DELETE)
        .share_mode(SHARE_READ_DELETE)
        .open(&f.path)?;
    let mut data = Vec::new();
    held.read_to_end(&mut data)?;
    if Hash::from(Sha256::digest(&data)) != f.sha256 {
        return Err(io::Error::other("the file changed after it was scanned, scan it again"));
    }
    let time = store::now();
    let item = Item {
        path: f.path.clone(), threat: f.threat.clone(), sha256: f.sha256, time,
        firewall_requested: Some(firewall_requested), id: String::new(),
    };
    let vault = seal(&item, data)?;
    // Every sealed file differs, so two copies of one threat keep separate vault files and the name reveals neither.
    let dest = dir().join(format!("{time}-{}.vault", &store::hex(&Sha256::digest(&vault))[..20]));
    store::write_atomic(&dest, &vault)?;
    // Not by path: a swapped folder link could point the service, which may delete anything, at another file.
    if let Err(e) = win::delete_open(&held) {
        let _ = fs::remove_file(&dest);
        return Err(io::Error::new(e.kind(), format!("could not remove the file: {e}")));
    }
    Ok(())
}

pub fn list() -> Vec<Item> {
    list_in(&dir())
}

fn list_in(dir: &Path) -> Vec<Item> {
    let mut items: Vec<Item> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "vault"))
        .filter_map(|e| {
            let vault = e.path();
            let read = File::open(&vault).and_then(|f| read_details(&mut BufReader::new(f)));
            let (mut item, key) = read.map_err(|e| warn(&vault, "cannot be read and was left alone", &e)).ok()?;
            if key.is_none() && let Err(e) = convert(&vault) {
                warn(&vault, "could not be encrypted yet", &e);
            }
            item.id = e.file_name().to_string_lossy().into();
            Some(item)
        })
        .collect();
    items.sort_by_key(|i| std::cmp::Reverse(i.time));
    items
}

/// Puts the file back and trusts that exact content from now on.
pub fn restore(item: &Item) -> io::Result<()> {
    restore_from(&dir().join(&item.id), item)
}

fn restore_from(vault: &Path, item: &Item) -> io::Result<()> {
    let mut r = BufReader::new(File::open(vault)?);
    let (_, key) = read_details(&mut r)?;
    let data = read_content(&mut r, key)?;
    drop(r);
    if Hash::from(Sha256::digest(&data)) != item.sha256 {
        return Err(damaged());
    }
    if let Some(parent) = item.path.parent() {
        fs::create_dir_all(parent)?;
    }
    // create_new: never overwrite something that has since taken this name.
    let mut out = OpenOptions::new().write(true).create_new(true).open(&item.path)?;
    // Trusted before the content lands, or the guard would take it straight back.
    let written = store::add_hashes("allowed.txt", [item.sha256]).and_then(|_| {
        out.write_all(&data)?;
        out.sync_all()
    });
    drop(out);
    if let Err(e) = written {
        let _ = fs::remove_file(&item.path);
        return Err(e);
    }
    if item.firewall_requested.unwrap_or(true) {
        crate::firewall::remove(&item.path);
    }
    remove(vault)
}

pub fn delete(item: &Item) -> io::Result<()> {
    remove(&dir().join(&item.id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Level;

    /// Points the data folder at a temporary one, once for all tests here.
    fn root() -> PathBuf {
        static ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        let set = || {
            let root = std::env::temp_dir().join(format!("holdfast-test-{}", std::process::id()));
            // SAFETY: the only place in the tests that changes the environment.
            unsafe { std::env::set_var("HOLDFAST_DATA", root.join("data")) };
            root
        };
        ROOT.get_or_init(set).clone()
    }

    fn holds(file: &[u8], text: &[u8]) -> bool {
        file.windows(text.len()).any(|w| w == text)
    }

    fn sample_item(path: &Path, content: &[u8], firewall_requested: Option<bool>) -> Item {
        let sha256 = Sha256::digest(content).into();
        Item { path: path.into(), threat: "Old.Threat".into(), sha256, time: 5, firewall_requested, id: String::new() }
    }

    #[test]
    fn older_entries_are_encrypted_when_listed_and_still_restore() {
        let root = root().join("older");
        let (dir, target) = (root.join("quarantine"), root.join("private-name.bin"));
        fs::create_dir_all(&dir).unwrap();
        let content = b"line one\nline two";
        let mut scrambled = content.to_vec();
        scramble(&mut scrambled);
        // Written out as the older version did: a JSON line, then the scrambled content. "b" lacks the newest field.
        let mut json = serde_json::to_value(sample_item(&target, content, Some(false))).unwrap();
        let old = |json: &serde_json::Value| [json.to_string().as_bytes(), b"\n", &scrambled].concat();
        fs::write(dir.join("a.vault"), old(&json)).unwrap();
        json.as_object_mut().unwrap().remove("firewall_requested");
        fs::write(dir.join("b.vault"), old(&json)).unwrap();

        let mut items = list_in(&dir);
        items.sort_by(|a, b| a.id.cmp(&b.id));
        assert_eq!(items.iter().map(|i| (&i.id[..], i.firewall_requested)).collect::<Vec<_>>(), [("a.vault", Some(false)), ("b.vault", None)]);
        for item in &items {
            let raw = fs::read(dir.join(&item.id)).unwrap();
            assert!(raw.starts_with(MAGIC));
            for secret in [&b"private-name"[..], b"Old.Threat", b"sha256", content, &scrambled] {
                assert!(!holds(&raw, secret), "{}", String::from_utf8_lossy(secret));
            }
        }
        let again = list_in(&dir);
        assert_eq!(again.len(), 2);
        assert!(again.iter().all(|i| i.path == target && i.threat == "Old.Threat" && i.time == 5));
        assert_eq!(again.iter().find(|i| i.id == "b.vault").unwrap().firewall_requested, None, "still unknown");

        restore_from(&dir.join("a.vault"), &items[0]).unwrap();
        assert_eq!(fs::read(&target).unwrap(), content);
        assert!(!dir.join("a.vault").exists());
        // A conversion that lost the race against a removal must not bring the file back.
        assert!(convert(&dir.join("a.vault")).is_err() && !dir.join("a.vault").exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_damaged_or_foreign_entry_is_refused_and_kept() {
        let root = root().join("damaged");
        let (dir, target) = (root.join("quarantine"), root.join("target.bin"));
        fs::create_dir_all(&dir).unwrap();
        let vault = dir.join("a.vault");
        let item = sample_item(&target, b"content", Some(false));
        let good = seal(&item, b"content".to_vec()).unwrap();
        let key_at = MAGIC.len() + 4;
        let key_end = key_at + u32::from_le_bytes(good[MAGIC.len()..key_at].try_into().unwrap()) as usize;

        let changed = |at: usize| {
            let mut bad = good.clone();
            bad[at] ^= 1;
            bad
        };
        let mut foreign = good.clone();
        foreign[key_at..key_end].copy_from_slice(&store::for_another_account(good[key_at..key_end].to_vec()));
        // The key, the details, their length, and a missing end: not listed, not restored.
        for bad in [foreign, changed(key_end - 1), changed(key_end + 4 + TAG), changed(key_end + 3), good[..key_end + 20].to_vec(), changed(0)] {
            fs::write(&vault, &bad).unwrap();
            assert!(list_in(&dir).is_empty());
            assert!(restore_from(&vault, &item).is_err() && !target.exists());
            assert_eq!(fs::read(&vault).unwrap(), bad, "kept as it was");
        }
        // Damaged content only shows when it is needed, and must fail its own check, not just the hash.
        fs::write(&vault, changed(good.len() - 1)).unwrap();
        assert_eq!(list_in(&dir).len(), 1);
        let mut r = BufReader::new(File::open(&vault).unwrap());
        let (_, key) = read_details(&mut r).unwrap();
        assert!(read_content(&mut r, key).is_err());
        drop(r);
        assert!(restore_from(&vault, &item).is_err() && !target.exists() && vault.exists());

        fs::write(&vault, &good).unwrap();
        restore_from(&vault, &item).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"content");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn round_trip_and_refusals() {
        let root = root();
        let path = root.join("sample.bin");
        fs::create_dir_all(&root).unwrap();
        fs::write(&path, b"line one\nline two").unwrap();
        let sha256: Hash = Sha256::digest(b"line one\nline two").into();
        let f = Finding { path: path.clone(), threat: "T".into(), level: Level::Malicious, sha256 };

        assert!(add(&Finding { sha256: [0; 32], ..f.clone() }).is_err());
        assert!(path.exists(), "a file that changed since the scan is left alone");

        let writer = OpenOptions::new().append(true).open(&path).unwrap();
        assert!(add(&f).is_err(), "a file still being written is not taken");
        assert!(path.exists() && list().is_empty());
        drop(writer);

        add(&f).unwrap();
        assert!(!path.exists());
        let item = list().remove(0);
        assert_eq!(item.firewall_requested, Some(false));
        let mut legacy = serde_json::to_value(&item).unwrap();
        legacy.as_object_mut().unwrap().remove("firewall_requested");
        assert_eq!(serde_json::from_value::<Item>(legacy).unwrap().firewall_requested, None);
        let raw = fs::read(dir().join(&item.id)).unwrap();
        assert!(!item.id.contains(&store::hex(&sha256)[..12]), "the name does not identify the content");
        assert!(!holds(&raw, b"line one") && !holds(&raw, b"sample.bin") && !holds(&raw, b"threat"));

        fs::write(&path, b"newer file").unwrap();
        assert!(restore(&item).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"newer file", "restore never overwrites");

        fs::remove_file(&path).unwrap();
        restore(&item).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"line one\nline two");
        assert!(list().is_empty() && store::load_hashes("allowed.txt").contains(&sha256));
        assert!(!store::recent_events(10).iter().any(|e| e.text.contains("Firewall could not remove")));
        add_with_firewall(&f, true).unwrap();
        assert_eq!(list().remove(0).firewall_requested, Some(true));
        delete(&list().remove(0)).unwrap();
        assert!(list().is_empty());
        // The data folder itself stays, because parallel tests write to it and a folder being deleted is refused.
        // An active scanner can hold a file in the folder for a moment.
        for attempt in 0..20 {
            match fs::remove_dir_all(dir()) {
                Ok(()) => break,
                Err(e) if attempt == 19 => panic!("quarantine test cleanup failed: {e}"),
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(250)),
            }
        }
    }
}
