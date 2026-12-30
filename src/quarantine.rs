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
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::Mutex;
use std::time::Duration;
use windows_sys::Win32::Security::Cryptography::*;
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, GetFinalPathNameByHandleW, GetLongPathNameW,
};
use windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles;

const MAGIC: &[u8] = b"HFQUAR2\n";
const TAG: usize = 16;
/// Far more than the details or the protected key ever need, so a damaged length cannot ask for all memory.
const MAX_PART: usize = 1 << 20;
/// The scheduled task that reaches the service's quarantine. It has no trigger, so one left by a crash never starts.
const TASK: &str = "Holdfast quarantine recovery";

type Key = [u8; 32];

/// Each key encrypts exactly these two things once, so their numbers can serve as nonces.
#[derive(Clone, Copy)]
enum Part {
    Details = 1,
    Content = 2,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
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
    store::lock(&dir.join("quarantine.lock"))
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

#[derive(Clone, Debug, Default)]
pub struct Listing {
    pub items: Vec<Item>,
    /// Number of quarantine entries (or directory reads) that could not be opened or decrypted.
    pub unreadable: usize,
    /// Set when the quarantine folder itself could not be read cleanly.
    pub dir_error: Option<String>,
}

impl Listing {
    pub fn is_incomplete(&self) -> bool {
        self.unreadable > 0 || self.dir_error.is_some()
    }

    pub fn summary(&self) -> Option<String> {
        match (&self.dir_error, self.unreadable) {
            (Some(err), 0) => Some(format!("The quarantine folder could not be read: {err}")),
            (Some(err), n) => Some(format!(
                "The quarantine folder could not be fully read ({err}), and {n} quarantined item(s) could not be opened or decrypted."
            )),
            (None, 0) => None,
            (None, 1) => Some("1 quarantined item could not be opened or decrypted and was left in place.".into()),
            (None, n) => Some(format!("{n} quarantined items could not be opened or decrypted and were left in place.")),
        }
    }
}

pub fn list() -> Vec<Item> {
    list_with_status().items
}

/// Lists readable quarantined items alongside any directory or decryption failures, so incomplete
/// results are never mistaken for an empty quarantine.
pub fn list_with_status() -> Listing {
    list_report_in(&store::data_dir().join("quarantine"))
}

fn list_in(dir: &Path) -> Vec<Item> {
    list_report_in(dir).items
}

fn list_report_in(dir: &Path) -> Listing {
    match dir.try_exists() {
        Ok(false) => return Listing::default(),
        Err(e) => {
            return Listing {
                items: Vec::new(),
                unreadable: 0,
                dir_error: Some(e.to_string()),
            };
        }
        Ok(true) => {}
    }
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Listing::default(),
        Err(e) => {
            return Listing {
                items: Vec::new(),
                unreadable: 0,
                dir_error: Some(e.to_string()),
            };
        }
    };
    let mut listing = Listing::default();
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                listing.unreadable += 1;
                if listing.dir_error.is_none() {
                    listing.dir_error = Some(e.to_string());
                }
                continue;
            }
        };
        let vault = entry.path();
        if !vault.extension().is_some_and(|x| x == "vault") {
            continue;
        }
        let read = File::open(&vault).and_then(|f| read_details(&mut BufReader::new(f)));
        let (mut item, key) = match read {
            Ok(ok) => ok,
            Err(e) => {
                warn(&vault, "cannot be read and was left alone", &e);
                if e.kind() != io::ErrorKind::NotFound {
                    listing.unreadable += 1;
                }
                continue;
            }
        };
        if key.is_none() && let Err(e) = convert(&vault) {
            warn(&vault, "could not be encrypted yet", &e);
        }
        item.id = entry.file_name().to_string_lossy().into();
        listing.items.push(item);
    }
    listing.items.sort_by_key(|i| std::cmp::Reverse(i.time));
    listing
}

/// What `list` had to leave out, given how many items it found.
pub fn unlisted(listed: usize) -> Option<String> {
    unlisted_in(&dir(), listed)
}

fn unlisted_in(dir: &Path, listed: usize) -> Option<String> {
    let stored = match fs::read_dir(dir) {
        Ok(entries) => entries.flatten().filter(|e| e.path().extension().is_some_and(|x| x == "vault")).count(),
        Err(e) => return Some(format!("The quarantine folder could not be read: {e}")),
    };
    let left = stored.saturating_sub(listed);
    (left > 0).then(|| format!("{left} more could not be opened and were kept in {}. They are damaged or belong to another account.", dir.display()))
}

/// Puts the file back and trusts that exact content from now on.
pub fn restore(item: &Item) -> io::Result<()> {
    restore_from(&dir().join(&item.id), item, true)
}

/// The path the open file really has.
fn final_path(file: &File) -> Option<PathBuf> {
    let mut buf = vec![0; 32768];
    // SAFETY: the buffer has the length given, and the handle is open.
    let len = unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
    (1..buf.len()).contains(&len).then(|| std::ffi::OsString::from_wide(&buf[..len]).into())
}

/// The same path without shortened names such as PROGRA~1. Links stay as they are.
fn long_path(path: &Path) -> Option<PathBuf> {
    let mut buf = vec![0; 32768];
    // SAFETY: the path ends in zero and the buffer has the length given.
    let len = unsafe { GetLongPathNameW(win::wide(path).as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    (1..buf.len()).contains(&len).then(|| std::ffi::OsString::from_wide(&buf[..len]).into())
}

/// True when the open file is at this path and not at the far side of a link.
fn is_at(file: &File, path: &Path) -> bool {
    let plain = |p: PathBuf| p.to_string_lossy().trim_start_matches(r"\\?\").to_lowercase();
    final_path(file).is_some_and(|real| long_path(path).is_some_and(|path| plain(real) == plain(path)))
}

/// Never overwrites something that has since taken this name. Nobody else can open the file until it is closed.
fn create(path: &Path, follow_links: bool) -> io::Result<File> {
    if !follow_links {
        store::refuse_links(path)?;
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let out = OpenOptions::new()
        .write(true)
        .access_mode(FILE_GENERIC_WRITE | DELETE)
        .share_mode(0)
        .create_new(true)
        .open(path)?;
    // Asked of the open file, because a link could have been made after the first look.
    if !follow_links && !is_at(&out, path) {
        let _ = win::delete_open(&out);
        return Err(io::Error::other(format!("{} leads to another place", path.display())));
    }
    Ok(out)
}

/// Trusts the content once all of it is on disk, and only then lets anyone open the file. The guard finds it either
/// locked, which it tries again later, or trusted. A failure removes the file and leaves the trusted list alone.
fn fill(mut out: File, data: &[u8], trust: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
    let filled = out.write_all(data).and_then(|_| out.sync_all()).and_then(|_| trust());
    filled.map_err(|e| match win::delete_open(&out) {
        Ok(()) => e,
        Err(left) => io::Error::new(e.kind(), format!("{e}. The unfinished file could not be removed: {left}")),
    })
}

/// SYSTEM must not follow links: whoever owns the folder could have it write anywhere.
fn restore_from(vault: &Path, item: &Item, follow_links: bool) -> io::Result<()> {
    let mut r = BufReader::new(File::open(vault)?);
    let (_, key) = read_details(&mut r)?;
    let data = read_content(&mut r, key)?;
    drop(r);
    if Hash::from(Sha256::digest(&data)) != item.sha256 {
        return Err(damaged());
    }
    fill(create(&item.path, follow_links)?, &data, || store::add_hashes("allowed.txt", [item.sha256]).map(drop))?;
    if item.firewall_requested.unwrap_or(true) {
        crate::firewall::remove(&item.path);
    }
    remove(vault).map_err(|e| io::Error::new(e.kind(), format!("the file was restored, but its stored copy could not be removed: {e}")))
}

/// Runs `list`, `restore <id>` or `restore --all` on the quarantine of the Windows service. Windows opens its files only
/// for SYSTEM, so a scheduled task does the work. It needs neither the service nor its installed .exe, and so also
/// works after the service was removed.
pub fn in_service(args: &[&str]) -> Result<String, String> {
    if !crate::service::is_admin() {
        return Err("only an administrator can reach what the Windows service quarantined. Run this again in a terminal opened as administrator".into());
    }
    // They become part of a command line.
    if !args.iter().all(|a| a.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b))) {
        return Err("no such item".into());
    }
    ask_system(args).map_err(|e| format!("the quarantine of the Windows service could not be reached, and nothing in it was deleted: {e}"))?
}

fn ask_system(args: &[&str]) -> io::Result<Result<String, String>> {
    let _one_at_a_time = store::lock(&store::data_dir().join("recovery.lock"))?;
    // SYSTEM must only run what a normal user cannot replace, just like the service.
    let dir = win::known_folder(&FOLDERID_ProgramFiles)?.join("Holdfast");
    let [exe, task, answer] = ["recovery.exe", "recovery.xml", "recovery.json"].map(|name| dir.join(name));
    fs::create_dir_all(&dir)?;
    let result = (|| {
        store::write_atomic(&exe, &fs::read(std::env::current_exe()?)?)?;
        // An answer from an earlier run that was cut off.
        if let Err(e) = fs::remove_file(&answer)
            && e.kind() != io::ErrorKind::NotFound
        {
            return Err(e);
        }
        let text: Vec<u8> = task_xml(&exe, args).encode_utf16().flat_map(u16::to_le_bytes).collect();
        store::write_atomic_admin_only(&task, &text)?;
        schtasks(&["/create", "/f", "/tn", TASK, "/xml", &task.to_string_lossy()])?;
        schtasks(&["/run", "/tn", TASK])?;
        for _ in 0..1200 {
            match fs::read(&answer) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => std::thread::sleep(Duration::from_millis(100)),
                text => return Ok(serde_json::from_slice(&text?)?),
            }
        }
        Err(io::Error::other("no answer after two minutes. It may still be working, so list the quarantine again later"))
    })();
    let _ = schtasks(&["/delete", "/f", "/tn", TASK]);
    let _ = fs::remove_file(&task);
    let _ = fs::remove_file(&answer);
    // The copy answers a moment before it ends and lets go of its file.
    for _ in 0..50 {
        if fs::remove_file(&exe).is_ok() || !exe.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = fs::remove_dir(&dir); // Only when it is empty, so when the service is not installed.
    result
}

/// Starts with the mark that tells Windows this is UTF-16.
fn task_xml(exe: &Path, args: &[&str]) -> String {
    format!(
        r#"{}<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals><Principal id="System"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
  </Settings>
  <Actions Context="System"><Exec><Command>"{}"</Command><Arguments>service-quarantine {}</Arguments></Exec></Actions>
</Task>"#,
        '\u{feff}', exe.display(), args.join(" ")
    )
}

fn schtasks(args: &[&str]) -> io::Result<()> {
    let out = win::hidden(win::system32("schtasks.exe")).args(args).output()?;
    if out.status.success() { Ok(()) } else { Err(io::Error::other(String::from_utf8_lossy(&out.stderr).trim().to_string())) }
}

/// The scheduled task's side: does the work as SYSTEM and leaves the answer next to its .exe.
pub fn answer_admin(args: &[String]) -> Result<(), String> {
    let answer = || {
        let result = work_in(&dir(), args);
        // The names of everyone's files are in it, and all users can read that folder.
        store::write_atomic_admin_only(&std::env::current_exe()?.with_extension("json"), &serde_json::to_vec(&result)?)
    };
    answer().map_err(|e: io::Error| e.to_string())
}

fn work_in(dir: &Path, args: &[String]) -> Result<String, String> {
    let items = list_in(dir);
    let unlisted = unlisted_in(dir, items.len());
    let line = |i: &Item| format!("{}  {}  {}", i.id, i.threat, i.path.display());
    if args == ["list"] {
        return Ok(items.iter().map(line).chain(unlisted).collect::<Vec<_>>().join("\n"));
    }
    let [command, which] = args else { return Err("unknown request".into()) };
    if command != "restore" {
        return Err("unknown request".into());
    }
    let all = which == "--all";
    let (mut lines, mut complete) = (Vec::new(), true);
    for i in items.iter().filter(|i| all || i.id == *which) {
        match restore_from(&dir.join(&i.id), i, false) {
            Ok(()) => lines.push(format!("restored  {}", line(i))),
            Err(e) => {
                complete = false;
                lines.push(format!("NOT restored  {}: {e}", line(i)));
            }
        }
    }
    if lines.is_empty() && !all {
        lines.push("no such item".into());
        complete = false;
    }
    // Asked for by id, the others do not matter unless that id is one of them.
    if let Some(unlisted) = unlisted
        && (all || !complete)
    {
        lines.push(unlisted);
        complete = false;
    }
    if lines.is_empty() {
        lines.push("nothing to restore".into());
    }
    if complete { Ok(lines.join("\n")) } else { Err(lines.join("\n")) }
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

        restore_from(&dir.join("a.vault"), &items[0], true).unwrap();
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
            assert!(restore_from(&vault, &item, true).is_err() && !target.exists());
            assert_eq!(fs::read(&vault).unwrap(), bad, "kept as it was");
        }
        // Damaged content only shows when it is needed, and must fail its own check, not just the hash.
        fs::write(&vault, changed(good.len() - 1)).unwrap();
        assert_eq!(list_in(&dir).len(), 1);
        let mut r = BufReader::new(File::open(&vault).unwrap());
        let (_, key) = read_details(&mut r).unwrap();
        assert!(read_content(&mut r, key).is_err());
        drop(r);
        assert!(restore_from(&vault, &item, true).is_err() && !target.exists() && vault.exists());

        fs::write(&vault, &good).unwrap();
        restore_from(&vault, &item, true).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"content");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn content_is_trusted_only_once_it_is_complete() {
        let root = root().join("trust");
        fs::create_dir_all(&root).unwrap();
        let target = root.join("target.bin");

        let trust = |hash| store::add_hashes("allowed.txt", [hash]).map(drop);
        let (known, new) = (Hash::from(Sha256::digest(b"known")), Hash::from(Sha256::digest(b"new")));
        trust(known).unwrap();
        for (hash, content) in [(known, &b"known"[..]), (new, b"new")] {
            // A handle that may not write stands in for a full or failing disk.
            fs::write(&target, b"").unwrap();
            let broken = OpenOptions::new().access_mode(FILE_GENERIC_READ | DELETE).open(&target).unwrap();
            assert!(fill(broken, content, || trust(hash)).is_err() && !target.exists());
        }
        let trusted = store::load_hashes("allowed.txt");
        assert!(trusted.contains(&known), "earlier trust stays");
        assert!(!trusted.contains(&new), "a failed write leaves no trust behind");

        let refused = fill(create(&target, true).unwrap(), b"content", || Err(io::Error::other("list")));
        assert!(refused.is_err() && !target.exists(), "never left behind untrusted");

        let checked = fill(create(&target, true).unwrap(), b"content", || {
            assert_eq!(target.metadata()?.len(), 7, "all of it is there");
            assert_eq!(File::open(&target).unwrap_err().raw_os_error(), Some(32), "the guard has to wait");
            Ok(())
        });
        checked.unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"content");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_service_side_restores_reports_and_never_follows_links() {
        let root = root().join("service");
        let (dir, real, link) = (root.join("quarantine"), root.join("real"), root.join("link"));
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&real).unwrap();
        let made = win::hidden(win::system32("cmd.exe")).args(["/c", "mklink", "/J"]).arg(&link).arg(&real).output().unwrap();
        assert!(made.status.success());
        let ask = |args: &[&str]| work_in(&dir, &args.iter().map(|a| a.to_string()).collect::<Vec<_>>());
        let store = |name: &str, target: &Path| {
            let sealed = seal(&sample_item(target, name.as_bytes(), Some(false)), name.into()).unwrap();
            fs::write(dir.join(name), sealed).unwrap();
        };
        let (good, second) = (root.join("gone").join("good.bin"), root.join("second.bin"));
        store("good.vault", &good);
        store("second.vault", &second);
        store("linked.vault", &link.join("evil.bin"));
        fs::write(dir.join("foreign.vault"), "unreadable").unwrap();

        let list = ask(&["list"]).unwrap();
        assert!(["good.vault", "second.vault", "linked.vault", "1 more could not be opened"].iter().all(|t| list.contains(t)), "{list}");
        assert!(ask(&["restore", "good.vault"]).unwrap().starts_with("restored"));
        assert_eq!(fs::read(&good).unwrap(), b"good.vault");
        assert!(ask(&["restore", "good.vault"]).unwrap_err().contains("no such item"));

        let rest = ask(&["restore", "--all"]).unwrap_err();
        assert_eq!(fs::read(&second).unwrap(), b"second.vault", "one failure does not stop the others");
        assert!(rest.contains("NOT restored  linked.vault") && rest.contains("is a link") && rest.contains("1 more"), "{rest}");
        assert!(fs::read_dir(&real).unwrap().next().is_none(), "nothing was written through the link");
        assert!(dir.join("linked.vault").exists() && dir.join("foreign.vault").exists());

        // The second check, for a link made after the first one.
        fs::write(real.join("a"), "").unwrap();
        assert!(is_at(&File::open(real.join("a")).unwrap(), &real.join("a")));
        assert!(!is_at(&File::open(link.join("a")).unwrap(), &link.join("a")));
        fs::remove_dir(&link).unwrap();
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_recovery_task_runs_as_system_and_never_by_itself() {
        let xml = task_xml(Path::new(r"C:\Program Files\Holdfast\recovery.exe"), &["restore", "5-ab.vault"]);
        assert!(xml.starts_with("\u{feff}<?xml") && xml.contains("<UserId>S-1-5-18</UserId>") && !xml.contains("Trigger"));
        assert!(xml.contains(r#"<Command>"C:\Program Files\Holdfast\recovery.exe"</Command><Arguments>service-quarantine restore 5-ab.vault</Arguments>"#));
        if !crate::service::is_admin() {
            assert!(in_service(&["list"]).unwrap_err().contains("administrator"));
        }
    }

    #[test]
    fn list_report_surfaces_directory_and_decryption_failures() {
        let root = root().join("list-report");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        // Non-existent quarantine folder is genuinely empty, not incomplete.
        let missing = list_report_in(&root.join("missing"));
        assert!(missing.items.is_empty() && !missing.is_incomplete() && missing.summary().is_none());

        // A file where the quarantine directory should be yields a directory error, never clean empty.
        let not_a_dir = root.join("not-a-dir");
        fs::write(&not_a_dir, b"occupied").unwrap();
        let bad_dir = list_report_in(&not_a_dir);
        assert!(bad_dir.items.is_empty());
        assert!(bad_dir.is_incomplete());
        assert!(bad_dir.dir_error.is_some());
        assert!(bad_dir.summary().unwrap().contains("could not be read"));

        // Damaged/foreign entries alongside a readable entry report both readable items and unreadable count.
        let dir = root.join("quarantine");
        fs::create_dir_all(&dir).unwrap();
        let good = seal(&sample_item(&root.join("good.bin"), b"ok", Some(false)), b"ok".to_vec()).unwrap();
        fs::write(dir.join("good.vault"), &good).unwrap();
        fs::write(dir.join("corrupt.vault"), b"not valid vault data").unwrap();
        let mut foreign = good.clone();
        let key_at = MAGIC.len() + 4;
        let key_end = key_at + u32::from_le_bytes(good[MAGIC.len()..key_at].try_into().unwrap()) as usize;
        foreign[key_at..key_end].copy_from_slice(&store::for_another_account(good[key_at..key_end].to_vec()));
        fs::write(dir.join("foreign.vault"), &foreign).unwrap();

        let mixed = list_report_in(&dir);
        assert_eq!(mixed.items.len(), 1);
        assert_eq!(mixed.items[0].id, "good.vault");
        assert_eq!(mixed.unreadable, 2);
        assert!(mixed.is_incomplete());
        assert!(mixed.summary().unwrap().contains("2 quarantined items"));

        // When only unreadable entries remain, items is empty but is_incomplete is still true.
        fs::remove_file(dir.join("good.vault")).unwrap();
        let only_bad = list_report_in(&dir);
        assert!(only_bad.items.is_empty());
        assert_eq!(only_bad.unreadable, 2);
        assert!(only_bad.is_incomplete());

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
