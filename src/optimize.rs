//! Startup programs that can be switched off and back on, and cleanup of old temporary files.
use crate::{store, win};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::ffi::OsString;
use std::fs::{self, File, Metadata};
use std::io;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::time::Duration;
use walkdir::WalkDir;
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    GetFinalPathNameByHandleW,
};
use windows_sys::Win32::System::Registry::*;
use windows_sys::Win32::UI::Shell::{FOLDERID_LocalAppData, FOLDERID_Startup};

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const APPROVED_RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
const APPROVED_RUN32_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32";
const APPROVED_FOLDER_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder";
/// Standard 12-byte StartupApproved value Windows writes when an item is enabled.
const APPROVED_ENABLED: [u8; 12] = [0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
/// Holdfast's own entry, written by `guard::turn_on`.
const OWN_ENTRY: &str = "Holdfast";
/// Starts a backup file that Windows encrypted for this account, because commands can hold passwords.
const PROTECTED: &[u8] = b"HFDPAPI1";
const MIN_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const USAGE: &str = "use holdfast optimize scan, clean or startup [disable <name> | enable <name>]";

#[derive(Clone, PartialEq, Debug)]
pub struct StartupItem {
    pub name: String,
    pub command: String,
    pub source: &'static str,
    pub can_toggle: bool,
    pub disabled_in_task_manager: bool,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct DisabledItem {
    pub name: String,
    pub command: String,
    /// Windows fills in variables such as %ProgramFiles% only for this kind of entry.
    pub expand: bool,
}

struct RunValue {
    item: DisabledItem,
    /// False when the registry holds something other than this name and text, so it could not be put back.
    exact: bool,
}

struct ApprovedValue {
    name: String,
    bytes: Vec<u8>,
    /// False when the value is not REG_BINARY or its name cannot be restored losslessly.
    exact: bool,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
struct ApprovedBackup {
    name: String,
    bytes: Vec<u8>,
}

struct StartupSource<'a> {
    hive: HKEY,
    run_key: &'a str,
    run_view: u32,
    approved_hive: HKEY,
    approved_key: &'a str,
    approved_view: u32,
    source: &'static str,
    user_toggle: bool,
}

fn is_approved_disabled(data: &[u8]) -> bool {
    data.first().is_some_and(|&b| b & 1 == 1)
}

fn windows_error(code: u32) -> String {
    io::Error::from_raw_os_error(code as i32).to_string()
}

fn same_name(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn run_values(hive: HKEY, key: &str) -> Result<Vec<RunValue>, String> {
    run_values_view(hive, key, 0)
}

fn run_values_view(hive: HKEY, key: &str, view: u32) -> Result<Vec<RunValue>, String> {
    let mut handle = std::ptr::null_mut();
    // SAFETY: the path ends in zero.
    match unsafe { RegOpenKeyExW(hive, win::wide(key).as_ptr(), 0, KEY_QUERY_VALUE | view, &mut handle) } {
        ERROR_SUCCESS => {}
        ERROR_FILE_NOT_FOUND => return Ok(Vec::new()),
        e => return Err(windows_error(e)),
    }
    let mut found = Vec::new();
    // The longest name Windows allows, and data that grows when needed.
    let (mut name, mut data) = (vec![0u16; 16384], vec![0u8; 4096]);
    let mut index = 0;
    let end = loop {
        let (mut name_len, mut data_len, mut kind) = (name.len() as u32, data.len() as u32, 0);
        // SAFETY: both buffers are as long as stated, and the handle is open.
        let status = unsafe {
            RegEnumValueW(handle, index, name.as_mut_ptr(), &mut name_len, std::ptr::null(), &mut kind, data.as_mut_ptr(), &mut data_len)
        };
        match status {
            ERROR_SUCCESS => {}
            ERROR_MORE_DATA => {
                data.resize((data_len as usize).max(data.len() * 2), 0);
                continue;
            }
            e => break e,
        }
        index += 1;
        let is_text = kind == REG_SZ || kind == REG_EXPAND_SZ;
        let units: Vec<u16> = data[..data_len as usize].as_chunks::<2>().0.iter().map(|&b| u16::from_le_bytes(b)).collect();
        let text = &units[..units.iter().rposition(|&u| u != 0).map_or(0, |last| last + 1)];
        let name = &name[..name_len as usize];
        let exact = is_text && [name, text].iter().all(|u| !u.contains(&0) && String::from_utf16(u).is_ok());
        let item = DisabledItem {
            name: String::from_utf16_lossy(name),
            command: if is_text { String::from_utf16_lossy(text) } else { "(not text)".into() },
            expand: kind == REG_EXPAND_SZ,
        };
        found.push(RunValue { item, exact });
    };
    unsafe { RegCloseKey(handle) };
    if end == ERROR_NO_MORE_ITEMS { Ok(found) } else { Err(windows_error(end)) }
}

fn approved_values(hive: HKEY, key: &str, view: u32) -> Result<Vec<ApprovedValue>, String> {
    let mut handle = std::ptr::null_mut();
    // SAFETY: the path ends in zero.
    match unsafe { RegOpenKeyExW(hive, win::wide(key).as_ptr(), 0, KEY_QUERY_VALUE | view, &mut handle) } {
        ERROR_SUCCESS => {}
        ERROR_FILE_NOT_FOUND => return Ok(Vec::new()),
        e => return Err(windows_error(e)),
    }
    let mut found = Vec::new();
    let (mut name, mut data) = (vec![0u16; 16384], vec![0u8; 64]);
    let mut index = 0;
    let end = loop {
        let (mut name_len, mut data_len, mut kind) = (name.len() as u32, data.len() as u32, 0);
        // SAFETY: both buffers are as long as stated, and the handle is open.
        let status = unsafe {
            RegEnumValueW(handle, index, name.as_mut_ptr(), &mut name_len, std::ptr::null(), &mut kind, data.as_mut_ptr(), &mut data_len)
        };
        match status {
            ERROR_SUCCESS => {}
            ERROR_MORE_DATA => {
                data.resize((data_len as usize).max(data.len() * 2), 0);
                continue;
            }
            e => break e,
        }
        index += 1;
        let name = &name[..name_len as usize];
        let exact = kind == REG_BINARY && !name.contains(&0) && String::from_utf16(name).is_ok();
        let bytes = if kind == REG_BINARY { data[..data_len as usize].to_vec() } else { Vec::new() };
        found.push(ApprovedValue { name: String::from_utf16_lossy(name), bytes, exact });
    };
    unsafe { RegCloseKey(handle) };
    if end == ERROR_NO_MORE_ITEMS { Ok(found) } else { Err(windows_error(end)) }
}

fn production_sources() -> [StartupSource<'static>; 3] {
    [
        StartupSource {
            hive: HKEY_CURRENT_USER,
            run_key: RUN_KEY,
            run_view: 0,
            approved_hive: HKEY_CURRENT_USER,
            approved_key: APPROVED_RUN_KEY,
            approved_view: 0,
            source: "this user",
            user_toggle: true,
        },
        StartupSource {
            hive: HKEY_LOCAL_MACHINE,
            run_key: RUN_KEY,
            run_view: KEY_WOW64_64KEY,
            approved_hive: HKEY_LOCAL_MACHINE,
            approved_key: APPROVED_RUN_KEY,
            approved_view: KEY_WOW64_64KEY,
            source: "all users",
            user_toggle: false,
        },
        StartupSource {
            hive: HKEY_LOCAL_MACHINE,
            run_key: RUN_KEY,
            run_view: KEY_WOW64_32KEY,
            approved_hive: HKEY_LOCAL_MACHINE,
            approved_key: APPROVED_RUN32_KEY,
            approved_view: KEY_WOW64_64KEY,
            source: "all users (32-bit)",
            user_toggle: false,
        },
    ]
}

fn list_startup_sources(sources: &[StartupSource<'_>]) -> Result<Vec<StartupItem>, String> {
    let mut items = Vec::new();
    for src in sources {
        let approved = approved_values(src.approved_hive, src.approved_key, src.approved_view)?;
        for v in run_values_view(src.hive, src.run_key, src.run_view)? {
            let approval = approved.iter().find(|a| same_name(&a.name, &v.item.name));
            let disabled_in_task_manager = approval.is_some_and(|a| a.exact && is_approved_disabled(&a.bytes));
            let approval_exact = approval.is_none_or(|a| a.exact);
            items.push(StartupItem {
                can_toggle: src.user_toggle && v.exact && approval_exact && !same_name(&v.item.name, OWN_ENTRY),
                name: v.item.name,
                command: v.item.command,
                source: src.source,
                disabled_in_task_manager,
            });
        }
    }
    Ok(items)
}

/// Everything that starts when this user signs in, from the Run keys (64-bit and 32-bit WOW64),
/// Task Manager's StartupApproved keys, and the Startup folder.
pub fn list_startup() -> Result<Vec<StartupItem>, String> {
    let mut items = list_startup_sources(&production_sources())?;
    let folder = win::known_folder(&FOLDERID_Startup).map_err(|e| e.to_string())?;
    let folder_approved = approved_values(HKEY_CURRENT_USER, APPROVED_FOLDER_KEY, 0)?;
    let files = fs::read_dir(folder).into_iter().flatten().flatten().map(|e| e.path());
    items.extend(files.filter(|p| p.file_name().is_some_and(|n| n != "desktop.ini")).map(|p| {
        let file_name = p.file_name().unwrap_or_default().to_string_lossy();
        let disabled_in_task_manager = folder_approved
            .iter()
            .find(|a| same_name(&a.name, &file_name))
            .is_some_and(|a| a.exact && is_approved_disabled(&a.bytes));
        StartupItem {
            name: p.file_stem().unwrap_or_default().to_string_lossy().into(),
            command: p.display().to_string(),
            source: "Startup folder",
            can_toggle: false,
            disabled_in_task_manager,
        }
    }));
    Ok(items)
}

fn backup_path() -> PathBuf {
    store::data_dir().join("disabled-startup.json")
}

fn approved_backup_path(backup: &Path) -> PathBuf {
    backup.with_extension("approved.json")
}

/// A damaged list is an error, never an empty list that the next save would make permanent.
fn read_list<T: DeserializeOwned>(path: &Path) -> Result<Vec<T>, String> {
    let file = match fs::read(path) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.to_string()),
    };
    let json = match file.strip_prefix(PROTECTED) {
        Some(sealed) => store::unprotect(sealed)
            .map_err(|e| format!("{} is damaged or belongs to another Windows account: {e}", path.display()))?,
        None => file,
    };
    serde_json::from_slice(&json).map_err(|e| format!("{} is damaged: {e}", path.display()))
}

fn read_backup(path: &Path) -> Result<Vec<DisabledItem>, String> {
    read_list(path)
}

fn read_approved_backup(path: &Path) -> Result<Vec<ApprovedBackup>, String> {
    read_list(path)
}

/// The text of a list from an older version, which kept it readable. A damaged list is not one, and stays as it is.
fn unprotected(path: &Path) -> Option<Vec<u8>> {
    let file = fs::read(path).ok()?;
    serde_json::from_slice::<serde_json::Value>(&file).is_ok().then_some(file)
}

/// Held while the list and the registry change together, so two copies of Holdfast cannot undo each other's work.
/// Also encrypts what an older version left readable.
fn lock(backup: &Path) -> Result<File, String> {
    let path = backup.with_extension("lock");
    if fs::symlink_metadata(&path).is_ok_and(|m| is_link(&m)) {
        return Err("refusing to use a redirected lock file".into());
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| e.to_string())?;
    file.lock().map_err(|e| e.to_string())?;
    for path in [backup.to_path_buf(), approved_backup_path(backup)] {
        if let Some(json) = unprotected(&path) {
            write_protected(&path, &json)?;
        }
    }
    Ok(file)
}

fn write_protected(path: &Path, json: &[u8]) -> Result<(), String> {
    let sealed = store::protect(json).map_err(|e| e.to_string())?;
    store::write_atomic(path, &[PROTECTED, &sealed].concat()).map_err(|e| e.to_string())
}

fn write_backup(path: &Path, items: &[DisabledItem]) -> Result<(), String> {
    write_protected(path, &serde_json::to_vec(items).unwrap())
}

fn write_approved_backup(path: &Path, items: &[ApprovedBackup]) -> Result<(), String> {
    write_protected(path, &serde_json::to_vec(items).unwrap())
}

pub fn list_disabled_startup() -> Result<Vec<DisabledItem>, String> {
    list_disabled_in(RUN_KEY, &backup_path())
}

/// Leaves out anything that is back in the registry, because it does start.
fn list_disabled_in(key: &str, backup: &Path) -> Result<Vec<DisabledItem>, String> {
    if [backup, &approved_backup_path(backup)].into_iter().any(|p| unprotected(p).is_some()) {
        lock(backup)?;
    }
    let active = run_values(HKEY_CURRENT_USER, key)?;
    let mut items = read_backup(backup)?;
    items.retain(|i| !active.iter().any(|v| same_name(&v.item.name, &i.name)));
    Ok(items)
}

pub fn disable_user_startup(name: &str) -> Result<(), String> {
    disable_in_with(RUN_KEY, Some(APPROVED_RUN_KEY), &backup_path(), name)?;
    store::log_event("info", format!("Startup program switched off: {name}"));
    Ok(())
}

pub fn enable_user_startup(name: &str) -> Result<(), String> {
    enable_in_with(RUN_KEY, Some(APPROVED_RUN_KEY), &backup_path(), name)?;
    store::log_event("info", format!("Startup program switched on: {name}"));
    Ok(())
}

#[cfg(test)]
fn disable_in(key: &str, backup: &Path, name: &str) -> Result<(), String> {
    disable_in_with(key, None, backup, name)
}

#[cfg(test)]
fn enable_in(key: &str, backup: &Path, name: &str) -> Result<(), String> {
    enable_in_with(key, None, backup, name)
}

fn disable_in_with(key: &str, approved_key: Option<&str>, backup: &Path, name: &str) -> Result<(), String> {
    if same_name(name, OWN_ENTRY) {
        return Err("Holdfast's own protection cannot be switched off here".into());
    }
    let _lock = lock(backup)?;
    let found = run_values(HKEY_CURRENT_USER, key)?.into_iter().find(|v| same_name(&v.item.name, name));
    let RunValue { item, exact } = found.ok_or("no startup program of this user has that name")?;
    if let Some(approved_key) = approved_key {
        let approved = approved_values(HKEY_CURRENT_USER, approved_key, 0)?;
        let current_approved = approved.iter().find(|a| same_name(&a.name, &item.name));
        if let Some(current) = current_approved {
            if !current.exact {
                return Err("this entry's Task Manager state could not be restored exactly, so it was left alone".into());
            }
            if is_approved_disabled(&current.bytes) {
                return Err("this startup program is already disabled in Task Manager".into());
            }
        }
        let ap_path = approved_backup_path(backup);
        let mut ap_saved = read_approved_backup(&ap_path)?;
        if let Some(at) = ap_saved.iter().position(|a| same_name(&a.name, &item.name)) {
            if current_approved.is_none_or(|c| c.bytes.as_slice() != APPROVED_ENABLED) {
                return Err(
                    "this entry's Task Manager state changed outside Holdfast since it was re-enabled, so it was left alone"
                        .into(),
                );
            }
            // Undo an earlier Holdfast re-enable of a Task Manager-disabled entry by restoring its exact prior bytes.
            let orig = ap_saved.remove(at);
            // SAFETY: both strings end in zero, and the byte length matches the slice.
            let status = unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    win::wide(approved_key).as_ptr(),
                    win::wide(&orig.name).as_ptr(),
                    REG_BINARY,
                    orig.bytes.as_ptr() as _,
                    orig.bytes.len() as u32,
                )
            };
            if status != ERROR_SUCCESS {
                return Err(windows_error(status));
            }
            return write_approved_backup(&ap_path, &ap_saved);
        }
    }
    if !exact {
        return Err("this entry holds text that could not be restored exactly, so it was left alone".into());
    }
    let mut saved = read_backup(backup)?;
    saved.retain(|i| !same_name(&i.name, name));
    let value = win::wide(&item.name);
    saved.push(item);
    // Saved first: a crash in between leaves the program on, never lost.
    write_backup(backup, &saved)?;
    // SAFETY: both strings end in zero.
    match unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, win::wide(key).as_ptr(), value.as_ptr()) } {
        ERROR_SUCCESS => Ok(()),
        e => Err(windows_error(e)),
    }
}

/// Clears a Task Manager disable in `StartupApproved` by saving the exact prior bytes first and writing
/// `APPROVED_ENABLED`. Returns `Ok(true)` when a disabled state was cleared, or `Ok(false)` otherwise.
fn enable_approved(approved_key: &str, backup: &Path, name: &str) -> Result<bool, String> {
    let Some(current) = approved_values(HKEY_CURRENT_USER, approved_key, 0)?
        .into_iter()
        .find(|a| same_name(&a.name, name))
    else {
        return Ok(false);
    };
    if !current.exact {
        return Err("this entry's Task Manager state could not be restored exactly, so it was left alone".into());
    }
    if !is_approved_disabled(&current.bytes) {
        return Ok(false);
    }
    let ap_path = approved_backup_path(backup);
    let mut ap_saved = read_approved_backup(&ap_path)?;
    ap_saved.retain(|a| !same_name(&a.name, &current.name));
    ap_saved.push(ApprovedBackup { name: current.name.clone(), bytes: current.bytes });
    // Saved first: a crash in between leaves the Task Manager state untouched, never lost.
    write_approved_backup(&ap_path, &ap_saved)?;
    // SAFETY: both strings end in zero, and APPROVED_ENABLED is 12 initialized bytes.
    let status = unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            win::wide(approved_key).as_ptr(),
            win::wide(&current.name).as_ptr(),
            REG_BINARY,
            APPROVED_ENABLED.as_ptr() as _,
            APPROVED_ENABLED.len() as u32,
        )
    };
    if status == ERROR_SUCCESS { Ok(true) } else { Err(windows_error(status)) }
}

fn enable_in_with(key: &str, approved_key: Option<&str>, backup: &Path, name: &str) -> Result<(), String> {
    let _lock = lock(backup)?;
    let mut saved = read_backup(backup)?;
    if let Some(at) = saved.iter().position(|i| same_name(&i.name, name)) {
        let item = saved.remove(at);
        // The program may have added itself again since, and its newer entry wins. Asked by name, whatever its type,
        // so only a clear "not there" from Windows leads to a write.
        // SAFETY: both strings end in zero, and nothing is read back.
        let current = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER, win::wide(key).as_ptr(), win::wide(&item.name).as_ptr(),
                RRF_RT_ANY, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(),
            )
        };
        if current != ERROR_SUCCESS && current != ERROR_FILE_NOT_FOUND {
            return Err(windows_error(current));
        }
        if let Some(approved_key) = approved_key {
            enable_approved(approved_key, backup, &item.name)?;
        }
        if current == ERROR_FILE_NOT_FOUND {
            let data = win::wide(&item.command);
            let kind = if item.expand { REG_EXPAND_SZ } else { REG_SZ };
            // SAFETY: every string ends in zero, and the size counts the bytes of data.
            let status = unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER, win::wide(key).as_ptr(), win::wide(&item.name).as_ptr(),
                    kind, data.as_ptr() as _, size_of_val(&data[..]) as u32,
                )
            };
            if status != ERROR_SUCCESS {
                return Err(windows_error(status));
            }
        }
        return write_backup(backup, &saved);
    }

    if let Some(approved_key) = approved_key {
        let run_exists = run_values(HKEY_CURRENT_USER, key)?.into_iter().any(|v| same_name(&v.item.name, name));
        if run_exists && enable_approved(approved_key, backup, name)? {
            return Ok(());
        }
    }

    Err("no switched-off startup program has that name".into())
}

#[derive(Default, Clone, Copy, PartialEq, Debug)]
pub struct JunkReport {
    pub files: u64,
    pub bytes: u64,
}

/// TEMP can be set to anything, so a folder that is not named like one for temporary files is refused.
fn junk_dirs(temp: PathBuf) -> Result<[PathBuf; 2], String> {
    if !temp.file_name().is_some_and(|n| n.eq_ignore_ascii_case("temp") || n.eq_ignore_ascii_case("tmp")) {
        return Err(format!("the TEMP setting points to {}, which does not look like a temporary folder", temp.display()));
    }
    let local = win::known_folder(&FOLDERID_LocalAppData).map_err(|e| e.to_string())?;
    Ok([temp, local.join("CrashDumps")])
}

fn total(work: fn(&Path, Duration) -> JunkReport) -> Result<JunkReport, String> {
    let reports = junk_dirs(std::env::temp_dir())?.map(|dir| work(&dir, MIN_AGE));
    Ok(JunkReport { files: reports.iter().map(|r| r.files).sum(), bytes: reports.iter().map(|r| r.bytes).sum() })
}

/// The most `clean_junk` would remove right now. Files in use still count, because finding out means opening every
/// one, which takes minutes beside another antivirus.
pub fn scan_junk() -> Result<JunkReport, String> {
    total(scan_dir)
}

pub fn clean_junk() -> Result<JunkReport, String> {
    let report = total(clean_dir)?;
    store::log_event("info", format!("Removed {}", describe(&report)));
    Ok(report)
}

fn scan_dir(root: &Path, min_age: Duration) -> JunkReport {
    sweep(root, min_age, false)
}

fn clean_dir(root: &Path, min_age: Duration) -> JunkReport {
    sweep(root, min_age, true)
}

fn sweep(root: &Path, min_age: Duration, remove: bool) -> JunkReport {
    let mut report = JunkReport::default();
    let Ok(real_root) = root.canonicalize() else { return report };
    let mut folders = Vec::new();
    // The filter also covers the root and links that Windows does not report as such.
    let walk = WalkDir::new(root).follow_root_links(false).into_iter();
    for entry in walk.filter_entry(|e| e.metadata().is_ok_and(|m| !is_link(&m))).flatten() {
        // Read when the folder was listed, so removing files below does not make it look recent.
        let Some(meta) = entry.metadata().ok().filter(|m| is_old(m, min_age)) else { continue };
        if meta.is_dir() {
            if entry.depth() > 0 {
                folders.push((entry.into_path(), meta.creation_time()));
            }
        } else if let Some(bytes) = if remove { delete_old(entry.path(), &real_root, min_age) } else { Some(meta.len()) } {
            report.files += 1;
            report.bytes += bytes;
        }
    }
    if remove {
        // Deepest first. Re-verify directory type and creation time on the opened handle so a newly created
        // regular file that took the directory's name is never deleted.
        for (folder, orig_created) in folders.iter().rev() {
            if let Some((handle, meta)) = open_inside(folder, &real_root)
                && meta.is_dir()
                && meta.creation_time() == *orig_created
            {
                let _ = win::delete_open(&handle);
            }
        }
    }
    report
}

/// The size of the file it deleted. None for anything recent, in use or out of place, which stays.
fn delete_old(path: &Path, real_root: &Path, min_age: Duration) -> Option<u64> {
    let (file, meta) = open_inside(path, real_root)?;
    if !meta.is_file() || !is_old(&meta, min_age) {
        return None;
    }
    win::delete_open(&file).ok()?;
    Some(meta.len())
}

/// Opens a file or folder for deletion if nothing else uses it and it really lies below the root.
fn open_inside(path: &Path, real_root: &Path) -> Option<(File, Metadata)> {
    // Sharing nothing makes this fail while any other program has the file open.
    let file = File::options()
        .access_mode(DELETE | FILE_READ_ATTRIBUTES)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    // Asked of the open file, because a folder on the way may have become a link since it was listed.
    (!is_link(&meta) && final_path(&file)?.starts_with(real_root)).then_some((file, meta))
}

fn is_link(meta: &Metadata) -> bool {
    meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

/// Unpacked files keep the old date from their archive, so the day they arrived here counts too.
fn is_old(meta: &Metadata, min_age: Duration) -> bool {
    [meta.modified(), meta.created()].into_iter().all(|t| t.is_ok_and(|t| t.elapsed().is_ok_and(|age| age >= min_age)))
}

/// Where an open file really is, in the same form as `canonicalize`.
fn final_path(file: &File) -> Option<PathBuf> {
    let mut buf = vec![0u16; 32768];
    // SAFETY: the buffer is as long as stated.
    let len = unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
    (1..buf.len()).contains(&len).then(|| OsString::from_wide(&buf[..len]).into())
}

fn describe(r: &JunkReport) -> String {
    format!("{} old temporary files, {:.1} MB", r.files, r.bytes as f64 / 1e6)
}

pub fn command(args: &[String]) -> Result<String, String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["scan"] => Ok(format!("Up to {} can be removed. Run holdfast optimize clean to do it.", describe(&scan_junk()?))),
        ["clean"] => Ok(format!("Removed {}.", describe(&clean_junk()?))),
        ["startup"] => {
            let on = list_startup()?.into_iter().map(|i| {
                let mut notes = vec![i.source];
                if i.disabled_in_task_manager {
                    notes.push("disabled in Task Manager");
                }
                if !i.can_toggle {
                    notes.push("cannot be changed here");
                }
                format!("{}  {}  ({})", i.name, i.command, notes.join(", "))
            });
            let off = list_disabled_startup()?.into_iter().map(|i| format!("{}  {}  (switched off)", i.name, i.command));
            Ok(on.chain(off).collect::<Vec<_>>().join("\n"))
        }
        ["startup", "disable", name] => disable_user_startup(name).map(|_| format!("{name} no longer starts at sign-in.")),
        ["startup", "enable", name] => enable_user_startup(name).map(|_| format!("{name} starts at sign-in again.")),
        _ => Err(USAGE.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::FileTimes;
    use std::os::windows::fs::FileTimesExt;
    use std::time::SystemTime;

    const DAY: Duration = MIN_AGE;

    fn temp(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("holdfast-{name}-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        root
    }

    /// Sets how many hours ago something was created and last changed. Works for folders too.
    fn age(path: &Path, created: u64, modified: u64) {
        let ago = |hours| SystemTime::now() - Duration::from_secs(hours * 3600);
        let f = File::options().write(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS).open(path).unwrap();
        f.set_times(FileTimes::new().set_created(ago(created)).set_modified(ago(modified))).unwrap();
    }

    fn put(path: &Path, created: u64, modified: u64) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "12345").unwrap();
        age(path, created, modified);
    }

    fn junction(link: &Path, target: &Path) {
        let made = win::hidden(win::system32("cmd.exe")).args(["/c", "mklink", "/J"]).arg(link).arg(target).output().unwrap();
        assert!(made.status.success());
    }

    #[test]
    fn cleanup_takes_only_what_is_old_unused_and_inside() {
        let base = temp("junk");
        let (root, outside) = (base.join("root"), base.join("outside"));
        let gone = [root.join("old.tmp"), root.join(r"done\deep\old.tmp")];
        let kept = [
            root.join("changed.tmp"),
            root.join("unpacked.tmp"),
            root.join(r"mixed\new.tmp"),
            root.join("open.tmp"),
            outside.join("precious.txt"),
        ];
        for path in gone.iter().chain([&root.join(r"mixed\old.tmp"), &kept[3], &kept[4]]) {
            put(path, 48, 25);
        }
        put(&kept[0], 48, 23);
        put(&kept[1], 23, 9000);
        put(&kept[2], 1, 1);
        junction(&root.join("link"), &outside);
        fs::create_dir_all(root.join("fresh")).unwrap();
        for folder in [r"done\deep", "done", "mixed"] {
            age(&root.join(folder), 48, 25);
        }
        // Shares everything, as many programs do, and must still count as in use.
        let held = File::open(&kept[3]).unwrap();

        let planned = scan_dir(&root, DAY);
        assert!(gone.iter().chain(&kept).all(|p| p.exists()), "looking removes nothing");
        assert_eq!(planned, JunkReport { files: 4, bytes: 20 }, "the file in use counts until it is tried");
        assert_eq!(clean_dir(&root, DAY), JunkReport { files: 3, bytes: 15 });
        assert!(!gone.iter().any(|p| p.exists()) && kept.iter().all(|p| p.exists()));
        assert!(!root.join("done").exists(), "folders left empty go too");
        assert!(root.join("mixed").exists() && root.join("fresh").exists() && root.join("link").exists());

        // Neither a linked root nor a file reached through a link is touched.
        let nothing = JunkReport::default();
        assert_eq!(clean_dir(&root.join("link"), DAY), nothing);
        let real_root = root.canonicalize().unwrap();
        assert_eq!(delete_old(&root.join(r"link\precious.txt"), &real_root, DAY), None);
        fs::create_dir(outside.join("empty")).unwrap();
        assert!(open_inside(&root.join(r"link\empty"), &real_root).is_none());
        assert!(kept[4].exists());
        assert_eq!(clean_dir(&root.join("missing"), DAY), nothing);
        drop(held);
        let planned = scan_dir(&root, DAY);
        assert_eq!(planned, JunkReport { files: 1, bytes: 5 });
        assert_eq!(clean_dir(&root, DAY), planned, "exact once nothing is in use");
        assert!(!kept[3].exists());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn only_a_temporary_folder_is_cleaned() {
        for bad in [r"C:\", r"C:\Users\sam\Documents", r"C:\Windows"] {
            assert!(junk_dirs(bad.into()).is_err(), "{bad}");
        }
        assert_eq!(junk_dirs(r"D:\TEMP".into()).unwrap()[0], Path::new(r"D:\TEMP"));
    }

    #[test]
    fn readable_startup_backups_are_encrypted_and_foreign_or_damaged_ones_refused() {
        let root = temp("startup-protect");
        let backup = root.join("disabled.json");
        let approved = approved_backup_path(&backup);
        // Never created: nothing here gets as far as the registry.
        let key = format!(r"Software\HoldfastTestProtect-{}", std::process::id());
        let items = [DisabledItem { name: "Sync".into(), command: r"C:\Sync.exe --token=hunter2".into(), expand: true }];
        let bytes = [ApprovedBackup { name: "Sync".into(), bytes: vec![3, 0, 0, 0, 0x11, 0xfe] }];
        // As the older version wrote them.
        fs::write(&backup, serde_json::to_vec_pretty(&items).unwrap()).unwrap();
        fs::write(&approved, serde_json::to_vec_pretty(&bytes).unwrap()).unwrap();
        assert_eq!(list_disabled_in(&key, &backup).unwrap(), items);
        for path in [&backup, &approved] {
            let raw = fs::read(path).unwrap();
            assert!(raw.starts_with(PROTECTED), "{}", path.display());
            assert!(!raw.windows(4).any(|w| w == b"Sync" || w == b"hunt"));
        }
        assert_eq!(read_backup(&backup).unwrap(), items);
        assert_eq!(read_approved_backup(&approved).unwrap(), bytes);

        let good = fs::read(&backup).unwrap();
        let foreign = [PROTECTED, &store::for_another_account(good[PROTECTED.len()..].to_vec())].concat();
        let mut altered = good.clone();
        *altered.last_mut().unwrap() ^= 1;
        for bad in [foreign, altered, good[..good.len() / 2].to_vec(), PROTECTED.to_vec()] {
            fs::write(&backup, &bad).unwrap();
            assert!(list_disabled_in(&key, &backup).is_err() && enable_in(&key, &backup, "Sync").is_err());
            assert_eq!(fs::read(&backup).unwrap(), bad, "kept, never replaced by an empty list");
        }
        assert!(run_values(HKEY_CURRENT_USER, &key).unwrap().is_empty());
        fs::remove_dir_all(&root).unwrap();
    }

    /// Runs against a key of its own, never the real startup programs.
    #[test]
    fn startup_programs_come_back_exactly_as_they_were() {
        let root = temp("startup");
        let backup = root.join("disabled.json");
        let key = format!(r"Software\HoldfastTest-{}", std::process::id());
        let items = |key: &str| run_values(HKEY_CURRENT_USER, key).unwrap().into_iter().map(|v| v.item).collect::<Vec<_>>();
        let entry = |name: &str, command: &str, expand| DisabledItem { name: name.into(), command: command.into(), expand };
        let plain = entry("Müsic", r#""C:\Apps\Müsic.exe" --tray"#, false);
        // Longer than the first buffer.
        let long = entry("Sync", &format!(r"%ProgramFiles%\Sync.exe {}", "x".repeat(5000)), true);
        let own = entry("Holdfast", "guard", false);
        // SAFETY: the path ends in zero. Clears what a failed run with the same process id left behind.
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, win::wide(&key).as_ptr()) };
        // Switching on also creates the key, so this fills it.
        write_backup(&backup, &[plain.clone(), long.clone(), own.clone()]).unwrap();
        assert!(items(&key).is_empty());
        for name in ["Müsic", "Sync", "Holdfast"] {
            enable_in(&key, &backup, name).unwrap();
        }
        assert_eq!(items(&key), [plain.clone(), long.clone(), own.clone()]);
        assert!(read_backup(&backup).unwrap().is_empty());

        assert!(disable_in(&key, &backup, "holdfast").is_err() && disable_in(&key, &backup, "absent").is_err());
        disable_in(&key, &backup, "sync").unwrap();
        disable_in(&key, &backup, "Müsic").unwrap();
        assert_eq!(items(&key), std::slice::from_ref(&own));
        assert_eq!(list_disabled_in(&key, &backup).unwrap(), [long.clone(), plain.clone()]);
        enable_in(&key, &backup, "Sync").unwrap();
        assert_eq!(items(&key), [own.clone(), long.clone()]);
        assert_eq!(read_backup(&backup).unwrap(), std::slice::from_ref(&plain));

        // A program that added itself again keeps its newer entry.
        write_backup(&backup, &[entry("Sync", "older", false)]).unwrap();
        assert!(list_disabled_in(&key, &backup).unwrap().is_empty());
        enable_in(&key, &backup, "Sync").unwrap();
        assert_eq!(items(&key), [own.clone(), long.clone()]);

        // So does an entry that is not even text, which cannot be switched off either.
        write_backup(&backup, &[entry("Odd", "older", false)]).unwrap();
        // SAFETY: the strings end in zero, and the data is one byte long.
        let odd = unsafe { RegSetKeyValueW(HKEY_CURRENT_USER, win::wide(&key).as_ptr(), win::wide("Odd").as_ptr(), REG_BINARY, [7u8].as_ptr() as _, 1) };
        assert_eq!(odd, ERROR_SUCCESS);
        enable_in(&key, &backup, "Odd").unwrap();
        assert_eq!(items(&key)[2].command, "(not text)");
        assert!(disable_in(&key, &backup, "Odd").is_err());
        unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, win::wide(&key).as_ptr(), win::wide("Odd").as_ptr()) };

        // A second copy of Holdfast waits for its turn.
        let held = lock(&backup).unwrap();
        std::thread::scope(|s| {
            let other = s.spawn(|| disable_in(&key, &backup, "Sync"));
            std::thread::sleep(Duration::from_millis(200));
            assert!(!other.is_finished() && items(&key).len() == 2);
            drop(held);
            other.join().unwrap().unwrap();
        });
        enable_in(&key, &backup, "Sync").unwrap();

        // Without a backup nothing is removed.
        fs::write(&backup, "damaged").unwrap();
        assert!(disable_in(&key, &backup, "Sync").is_err());
        assert_eq!(items(&key), [own, long]);
        assert_eq!(fs::read(&backup).unwrap(), b"damaged");
        // SAFETY: the path ends in zero.
        assert_eq!(unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, win::wide(&key).as_ptr()) }, ERROR_SUCCESS);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn task_manager_disabled_and_wow64_startup_entries_are_found_and_reversible() {
        let root = temp("startup-approved");
        let backup = root.join("disabled.json");
        let base = format!(r"Software\HoldfastTestApproved-{}", std::process::id());
        let user_run = format!(r"{base}\UserRun");
        let user_approved = format!(r"{base}\UserApproved");
        let machine64_run = format!(r"{base}\Machine64Run");
        let machine64_approved = format!(r"{base}\Machine64Approved");
        let machine32_run = format!(r"{base}\Machine32Run");
        let machine32_approved = format!(r"{base}\Machine32Approved");

        let set_str = |key: &str, name: &str, val: &str| {
            let data = win::wide(val);
            // SAFETY: strings end in zero and byte size matches the wide buffer.
            let st = unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    win::wide(key).as_ptr(),
                    win::wide(name).as_ptr(),
                    REG_SZ,
                    data.as_ptr() as _,
                    size_of_val(&data[..]) as u32,
                )
            };
            assert_eq!(st, ERROR_SUCCESS);
        };
        let set_bin = |key: &str, name: &str, bytes: &[u8]| {
            // SAFETY: strings end in zero and byte length matches slice.
            let st = unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    win::wide(key).as_ptr(),
                    win::wide(name).as_ptr(),
                    REG_BINARY,
                    bytes.as_ptr() as _,
                    bytes.len() as u32,
                )
            };
            assert_eq!(st, ERROR_SUCCESS);
        };

        // SAFETY: clears any leftover isolated test tree.
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, win::wide(&base).as_ptr()) };

        // 1. Verify production source table includes both 64-bit and 32-bit WOW64 all-users views and machine StartupApproved keys.
        let prod = production_sources();
        assert!(prod.iter().any(|s| s.hive == HKEY_LOCAL_MACHINE && s.run_view == KEY_WOW64_64KEY && s.approved_key == APPROVED_RUN_KEY));
        assert!(prod.iter().any(|s| s.hive == HKEY_LOCAL_MACHINE && s.run_view == KEY_WOW64_32KEY && s.approved_key == APPROVED_RUN32_KEY));
        // Read-only query against real HKLM 32-bit WOW64 Run view must succeed without admin rights.
        assert!(run_values_view(HKEY_LOCAL_MACHINE, RUN_KEY, KEY_WOW64_32KEY).is_ok());

        // 2. Populate isolated per-user, 64-bit machine, and 32-bit machine Run + StartupApproved keys.
        let tm_disabled_user: [u8; 12] = [0x03, 0, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let tm_disabled_m64: [u8; 12] = [0x07, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04];
        let tm_disabled_m32: [u8; 12] = [0x03, 0, 0, 0, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22];
        let tm_enabled: [u8; 12] = [0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

        set_str(&user_run, "Updater", r"C:\Apps\Updater.exe");
        set_bin(&user_approved, "Updater", &tm_disabled_user);
        set_str(&user_run, "Helper", r"C:\Apps\Helper.exe");
        set_bin(&user_approved, "Helper", &tm_enabled);
        set_str(&machine64_run, "SysTool", r"C:\Program Files\SysTool.exe");
        set_bin(&machine64_approved, "SysTool", &tm_disabled_m64);
        set_str(&machine32_run, "Legacy32", r"C:\Program Files (x86)\Legacy32.exe");
        set_bin(&machine32_approved, "Legacy32", &tm_disabled_m32);

        let sources = [
            StartupSource {
                hive: HKEY_CURRENT_USER,
                run_key: &user_run,
                run_view: 0,
                approved_hive: HKEY_CURRENT_USER,
                approved_key: &user_approved,
                approved_view: 0,
                source: "this user",
                user_toggle: true,
            },
            StartupSource {
                hive: HKEY_CURRENT_USER,
                run_key: &machine64_run,
                run_view: 0,
                approved_hive: HKEY_CURRENT_USER,
                approved_key: &machine64_approved,
                approved_view: 0,
                source: "all users",
                user_toggle: false,
            },
            StartupSource {
                hive: HKEY_CURRENT_USER,
                run_key: &machine32_run,
                run_view: 0,
                approved_hive: HKEY_CURRENT_USER,
                approved_key: &machine32_approved,
                approved_view: 0,
                source: "all users (32-bit)",
                user_toggle: false,
            },
        ];

        let listed = list_startup_sources(&sources).unwrap();
        assert_eq!(listed.len(), 4);
        let find = |n: &str| listed.iter().find(|i| i.name == n).unwrap().clone();
        assert!(find("Updater").disabled_in_task_manager && find("Updater").can_toggle);
        assert!(!find("Helper").disabled_in_task_manager && find("Helper").can_toggle);
        assert!(find("SysTool").disabled_in_task_manager && !find("SysTool").can_toggle);
        assert_eq!(find("Legacy32").source, "all users (32-bit)");
        assert!(find("Legacy32").disabled_in_task_manager && !find("Legacy32").can_toggle);

        // 3. Disabling an entry already disabled in Task Manager is refused without touching Run or StartupApproved.
        assert!(disable_in_with(&user_run, Some(&user_approved), &backup, "Updater").is_err());

        // 4. Re-enabling the Task Manager-disabled entry flips StartupApproved to enabled while preserving Run.
        enable_in_with(&user_run, Some(&user_approved), &backup, "updater").unwrap();
        let after_enable = list_startup_sources(&sources).unwrap();
        assert!(!after_enable.iter().find(|i| i.name == "Updater").unwrap().disabled_in_task_manager);
        let cur_bytes = approved_values(HKEY_CURRENT_USER, &user_approved, 0)
            .unwrap()
            .into_iter()
            .find(|a| a.name == "Updater")
            .unwrap()
            .bytes;
        assert_eq!(cur_bytes, APPROVED_ENABLED);

        // 5. Reversing (disabling again) restores the exact prior StartupApproved bytes (timestamp included) and leaves Run intact.
        disable_in_with(&user_run, Some(&user_approved), &backup, "Updater").unwrap();
        let after_restore = list_startup_sources(&sources).unwrap();
        let restored = after_restore.iter().find(|i| i.name == "Updater").unwrap();
        assert!(restored.disabled_in_task_manager);
        assert_eq!(restored.command, r"C:\Apps\Updater.exe");
        let restored_bytes = approved_values(HKEY_CURRENT_USER, &user_approved, 0)
            .unwrap()
            .into_iter()
            .find(|a| a.name == "Updater")
            .unwrap()
            .bytes;
        assert_eq!(restored_bytes, tm_disabled_user);
        assert!(read_approved_backup(&approved_backup_path(&backup)).unwrap().is_empty());

        // 6. Damaged approved backup refuses mutation without altering the registry.
        fs::write(approved_backup_path(&backup), "corrupt").unwrap();
        assert!(enable_in_with(&user_run, Some(&user_approved), &backup, "Updater").is_err());
        let still_bytes = approved_values(HKEY_CURRENT_USER, &user_approved, 0)
            .unwrap()
            .into_iter()
            .find(|a| a.name == "Updater")
            .unwrap()
            .bytes;
        assert_eq!(still_bytes, tm_disabled_user);

        // SAFETY: cleans up only the isolated test tree.
        assert_eq!(unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, win::wide(&base).as_ptr()) }, ERROR_SUCCESS);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn disable_refuses_stale_approved_backup_after_external_change() {
        let root = temp("startup-approved-ext");
        let backup = root.join("disabled.json");
        let base = format!(r"Software\HoldfastTestApprovedExt-{}", std::process::id());
        let user_run = format!(r"{base}\UserRun");
        let user_approved = format!(r"{base}\UserApproved");
        // SAFETY: clears any leftover isolated test tree.
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, win::wide(&base).as_ptr()) };

        let set_str = |key: &str, name: &str, val: &str| {
            let data = win::wide(val);
            // SAFETY: strings end in zero and byte size matches the wide buffer.
            let st = unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    win::wide(key).as_ptr(),
                    win::wide(name).as_ptr(),
                    REG_SZ,
                    data.as_ptr() as _,
                    size_of_val(&data[..]) as u32,
                )
            };
            assert_eq!(st, ERROR_SUCCESS);
        };
        let set_bin = |key: &str, name: &str, bytes: &[u8]| {
            // SAFETY: strings end in zero and byte length matches slice.
            let st = unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    win::wide(key).as_ptr(),
                    win::wide(name).as_ptr(),
                    REG_BINARY,
                    bytes.as_ptr() as _,
                    bytes.len() as u32,
                )
            };
            assert_eq!(st, ERROR_SUCCESS);
        };

        let tm_disabled: [u8; 12] = [0x03, 0, 0, 0, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let external_enabled: [u8; 12] = [0x02, 0, 0, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04];

        set_str(&user_run, "Updater", r"C:\Apps\Updater.exe");
        set_bin(&user_approved, "Updater", &tm_disabled);

        // Holdfast re-enables and saves tm_disabled in the approved backup.
        enable_in_with(&user_run, Some(&user_approved), &backup, "Updater").unwrap();
        assert_eq!(read_approved_backup(&approved_backup_path(&backup)).unwrap().len(), 1);

        // Another application later changes the StartupApproved value to a different enabled sequence.
        set_bin(&user_approved, "Updater", &external_enabled);

        // Disabling must refuse instead of silently overwriting the external state with the older backup.
        let err = disable_in_with(&user_run, Some(&user_approved), &backup, "Updater").unwrap_err();
        assert!(err.contains("changed") || err.contains("left alone"), "{err}");
        let cur_bytes = approved_values(HKEY_CURRENT_USER, &user_approved, 0)
            .unwrap()
            .into_iter()
            .find(|a| a.name == "Updater")
            .unwrap()
            .bytes;
        assert_eq!(cur_bytes, external_enabled);
        assert_eq!(run_values(HKEY_CURRENT_USER, &user_run).unwrap().len(), 1);
        assert_eq!(read_approved_backup(&approved_backup_path(&backup)).unwrap().len(), 1);

        // Deleting StartupApproved externally is also a mismatch and must be refused.
        // SAFETY: strings end in zero.
        assert_eq!(
            unsafe { RegDeleteKeyValueW(HKEY_CURRENT_USER, win::wide(&user_approved).as_ptr(), win::wide("Updater").as_ptr()) },
            ERROR_SUCCESS
        );
        assert!(disable_in_with(&user_run, Some(&user_approved), &backup, "Updater").is_err());
        assert!(approved_values(HKEY_CURRENT_USER, &user_approved, 0).unwrap().is_empty());
        assert_eq!(run_values(HKEY_CURRENT_USER, &user_run).unwrap().len(), 1);

        // SAFETY: cleans up only the isolated test tree.
        assert_eq!(unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, win::wide(&base).as_ptr()) }, ERROR_SUCCESS);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn enable_clears_task_manager_disable_even_with_saved_run_backup() {
        let root = temp("startup-rereg-tm");
        let backup = root.join("disabled.json");
        let base = format!(r"Software\HoldfastTestReregTm-{}", std::process::id());
        let user_run = format!(r"{base}\UserRun");
        let user_approved = format!(r"{base}\UserApproved");
        // SAFETY: clears any leftover isolated test tree.
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, win::wide(&base).as_ptr()) };

        let set_str = |key: &str, name: &str, val: &str| {
            let data = win::wide(val);
            // SAFETY: strings end in zero and byte size matches the wide buffer.
            let st = unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    win::wide(key).as_ptr(),
                    win::wide(name).as_ptr(),
                    REG_SZ,
                    data.as_ptr() as _,
                    size_of_val(&data[..]) as u32,
                )
            };
            assert_eq!(st, ERROR_SUCCESS);
        };
        let set_bin = |key: &str, name: &str, bytes: &[u8]| {
            // SAFETY: strings end in zero and byte length matches slice.
            let st = unsafe {
                RegSetKeyValueW(
                    HKEY_CURRENT_USER,
                    win::wide(key).as_ptr(),
                    win::wide(name).as_ptr(),
                    REG_BINARY,
                    bytes.as_ptr() as _,
                    bytes.len() as u32,
                )
            };
            assert_eq!(st, ERROR_SUCCESS);
        };

        let tm_disabled: [u8; 12] = [0x03, 0, 0, 0, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99];
        // Saved Run backup exists from an earlier Holdfast disable, while the app re-registered in Run
        // and Task Manager has it disabled in StartupApproved.
        write_backup(
            &backup,
            &[DisabledItem { name: "Updater".into(), command: r"C:\Apps\OldUpdater.exe".into(), expand: false }],
        )
        .unwrap();
        set_str(&user_run, "Updater", r"C:\Apps\NewUpdater.exe");
        set_bin(&user_approved, "Updater", &tm_disabled);

        enable_in_with(&user_run, Some(&user_approved), &backup, "Updater").unwrap();

        // The newer Run command stays, the obsolete Run backup is removed, and Task Manager disable is cleared.
        let run_items = run_values(HKEY_CURRENT_USER, &user_run).unwrap();
        assert_eq!(run_items.len(), 1);
        assert_eq!(run_items[0].item.command, r"C:\Apps\NewUpdater.exe");
        assert!(read_backup(&backup).unwrap().is_empty());

        let cur_bytes = approved_values(HKEY_CURRENT_USER, &user_approved, 0)
            .unwrap()
            .into_iter()
            .find(|a| a.name == "Updater")
            .unwrap()
            .bytes;
        assert_eq!(cur_bytes, APPROVED_ENABLED);

        // And because enable backed up the prior StartupApproved bytes, disabling again restores them.
        disable_in_with(&user_run, Some(&user_approved), &backup, "Updater").unwrap();
        let restored = approved_values(HKEY_CURRENT_USER, &user_approved, 0)
            .unwrap()
            .into_iter()
            .find(|a| a.name == "Updater")
            .unwrap()
            .bytes;
        assert_eq!(restored, tm_disabled);

        // SAFETY: cleans up only the isolated test tree.
        assert_eq!(unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, win::wide(&base).as_ptr()) }, ERROR_SUCCESS);
        fs::remove_dir_all(&root).unwrap();
    }
}
