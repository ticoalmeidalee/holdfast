//! Startup programs that can be switched off and back on, and cleanup of old temporary files.
use crate::{store, win};
use serde::{Deserialize, Serialize};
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
/// Holdfast's own entry, written by `guard::turn_on`.
const OWN_ENTRY: &str = "Holdfast";
const MIN_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const USAGE: &str = "use holdfast optimize scan, clean or startup [disable <name> | enable <name>]";

pub struct StartupItem {
    pub name: String,
    pub command: String,
    pub source: &'static str,
    pub can_toggle: bool,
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

fn windows_error(code: u32) -> String {
    io::Error::from_raw_os_error(code as i32).to_string()
}

fn same_name(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

fn run_values(hive: HKEY, key: &str) -> Result<Vec<RunValue>, String> {
    let mut handle = std::ptr::null_mut();
    // SAFETY: the path ends in zero.
    match unsafe { RegOpenKeyExW(hive, win::wide(key).as_ptr(), 0, KEY_QUERY_VALUE, &mut handle) } {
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

/// Everything that starts when this user signs in, from the Run keys and the Startup folder.
pub fn list_startup() -> Result<Vec<StartupItem>, String> {
    let mut items = Vec::new();
    for (hive, source) in [(HKEY_CURRENT_USER, "this user"), (HKEY_LOCAL_MACHINE, "all users")] {
        items.extend(run_values(hive, RUN_KEY)?.into_iter().map(|v| StartupItem {
            can_toggle: hive == HKEY_CURRENT_USER && v.exact && !same_name(&v.item.name, OWN_ENTRY),
            name: v.item.name,
            command: v.item.command,
            source,
        }));
    }
    let folder = win::known_folder(&FOLDERID_Startup).map_err(|e| e.to_string())?;
    let files = fs::read_dir(folder).into_iter().flatten().flatten().map(|e| e.path());
    items.extend(files.filter(|p| p.file_name().is_some_and(|n| n != "desktop.ini")).map(|p| StartupItem {
        name: p.file_stem().unwrap_or_default().to_string_lossy().into(),
        command: p.display().to_string(),
        source: "Startup folder",
        can_toggle: false,
    }));
    Ok(items)
}

fn backup_path() -> PathBuf {
    store::data_dir().join("disabled-startup.json")
}

/// A damaged list is an error, never an empty list that the next save would make permanent.
fn read_backup(path: &Path) -> Result<Vec<DisabledItem>, String> {
    match fs::read(path) {
        Ok(json) => serde_json::from_slice(&json).map_err(|e| format!("{} is damaged: {e}", path.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.to_string()),
    }
}

/// Held while the list and the registry change together, so two copies of Holdfast cannot undo each other's work.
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
    Ok(file)
}

fn write_backup(path: &Path, items: &[DisabledItem]) -> Result<(), String> {
    store::write_atomic(path, &serde_json::to_vec_pretty(items).unwrap()).map_err(|e| e.to_string())
}

pub fn list_disabled_startup() -> Result<Vec<DisabledItem>, String> {
    list_disabled_in(RUN_KEY, &backup_path())
}

/// Leaves out anything that is back in the registry, because it does start.
fn list_disabled_in(key: &str, backup: &Path) -> Result<Vec<DisabledItem>, String> {
    let active = run_values(HKEY_CURRENT_USER, key)?;
    let mut items = read_backup(backup)?;
    items.retain(|i| !active.iter().any(|v| same_name(&v.item.name, &i.name)));
    Ok(items)
}

pub fn disable_user_startup(name: &str) -> Result<(), String> {
    disable_in(RUN_KEY, &backup_path(), name)?;
    store::log_event("info", format!("Startup program switched off: {name}"));
    Ok(())
}

pub fn enable_user_startup(name: &str) -> Result<(), String> {
    enable_in(RUN_KEY, &backup_path(), name)?;
    store::log_event("info", format!("Startup program switched on: {name}"));
    Ok(())
}

fn disable_in(key: &str, backup: &Path, name: &str) -> Result<(), String> {
    if same_name(name, OWN_ENTRY) {
        return Err("Holdfast's own protection cannot be switched off here".into());
    }
    let _lock = lock(backup)?;
    let found = run_values(HKEY_CURRENT_USER, key)?.into_iter().find(|v| same_name(&v.item.name, name));
    let RunValue { item, exact } = found.ok_or("no startup program of this user has that name")?;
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

fn enable_in(key: &str, backup: &Path, name: &str) -> Result<(), String> {
    let _lock = lock(backup)?;
    let mut saved = read_backup(backup)?;
    let at = saved.iter().position(|i| same_name(&i.name, name)).ok_or("no switched-off startup program has that name")?;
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
    write_backup(backup, &saved)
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
                format!("{}  {}  ({}{})", i.name, i.command, i.source, if i.can_toggle { "" } else { ", cannot be changed here" })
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
}
