//! Ransomware rollback using Windows Volume Shadow Copies.
//! Lists snapshots, creates new ones (elevated), and restores files or folders safely and reversibly.
use crate::{guard, service, store, vpn, win};
use serde::Deserialize;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf, Prefix};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, ERROR_CANCELLED, ERROR_GEN_FAILURE, GENERIC_WRITE};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetKernelObjectSecurity, OWNER_SECURITY_INFORMATION, SetKernelObjectSecurity,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_READ_ATTRIBUTES, MOVEFILE_WRITE_THROUGH, MoveFileExW, REPLACEFILE_WRITE_THROUGH, ReplaceFileW, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};

const ELEVATED: &str = "--elevated";
const SHADOW_PREFIX: &str = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy";
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const CHUNK_SIZE: usize = 64 * 1024;
const USAGE: &str = "use holdfast rollback list, snapshot [C:\\] or restore <id> <path>";

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Snapshot {
    pub id: String,
    pub device_object: String,
    pub volume: String,
    pub created: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RestoreSummary {
    pub restored: usize,
    pub unchanged: usize,
    pub skipped: usize,
    pub errors: Vec<String>,
}

const LIST_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$vols = @{}
Get-CimInstance Win32_Volume | Where-Object { $_.DeviceID -and $_.DriveLetter } | ForEach-Object {
    $vols[$_.DeviceID] = $_.DriveLetter + '\'
}
$items = @(Get-CimInstance Win32_ShadowCopy | Sort-Object InstallDate -Descending | ForEach-Object {
    $vol = if ($vols.ContainsKey($_.VolumeName)) { $vols[$_.VolumeName] } else { $_.VolumeName }
    [PSCustomObject]@{
        id = $_.ID
        device_object = $_.DeviceObject
        volume = $vol
        created = if ($_.InstallDate) { $_.InstallDate.ToString('yyyy-MM-dd HH:mm:ss') } else { '' }
    }
})
if ($items.Count -eq 0) { '[]' } else { $items | ConvertTo-Json -Compress }
"#;

const SNAPSHOT_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$res = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{
    Volume = $env:HF_VOLUME
    Context = 'ClientAccessible'
}
if ($res.ReturnValue -ne 0) {
    throw "Volume Shadow Copy returned error code $($res.ReturnValue)"
}
$res.ShadowID
"#;

pub fn command(args: &[String]) -> Result<String, String> {
    let mut parts: Vec<&str> = args.iter().map(String::as_str).collect();
    if parts.last() == Some(&ELEVATED) {
        parts.pop();
        let code = work_elevated(&parts).map_or_else(
            |e| {
                store::log_event("warning", format!("Rollback {} failed: {e}", parts.first().unwrap_or(&"")));
                e.raw_os_error().filter(|&c| c != 0 && c != ERROR_CANCELLED as i32).unwrap_or(ERROR_GEN_FAILURE as i32)
            },
            |_| 0,
        );
        std::process::exit(code);
    }
    match parts[..] {
        ["list"] => {
            let snaps = list()?;
            if snaps.is_empty() {
                return Ok("No shadow copy snapshots found. Run holdfast rollback snapshot to create one.".into());
            }
            let lines: Vec<String> = snaps
                .iter()
                .map(|s| format!("{}  {}  {}  {}", s.id, s.volume, s.created, s.device_object))
                .collect();
            Ok(lines.join("\n"))
        }
        ["snapshot"] => create_snapshot("C:\\"),
        ["snapshot", volume] => create_snapshot(volume),
        ["restore", id, target] => {
            let target_path = std::path::absolute(target).map_err(|e| e.to_string())?;
            let snaps = list()?;
            let snap = snaps
                .iter()
                .find(|s| s.id.eq_ignore_ascii_case(id) || s.device_object.eq_ignore_ascii_case(id))
                .ok_or_else(|| format!("no shadow copy with id {id}. Run holdfast rollback list"))?;
            let summary = restore_snapshot(snap, &target_path)?;
            let mut msg = format!(
                "Restored {} file(s) from snapshot {} ({} unchanged, {} skipped).",
                summary.restored, snap.id, summary.unchanged, summary.skipped
            );
            if !summary.errors.is_empty() {
                msg += &format!(" {} error(s): {}", summary.errors.len(), summary.errors.join("; "));
            }
            store::log_event("info", format!("{msg} Target: {}", target_path.display()));
            if summary.errors.is_empty() { Ok(msg) } else { Err(msg) }
        }
        _ => Err(USAGE.into()),
    }
}

fn work_elevated(args: &[&str]) -> io::Result<()> {
    match args {
        ["snapshot", volume] => {
            let vol = normalize_volume(volume).map_err(io::Error::other)?;
            let id = create_snapshot_now(&vol).map_err(io::Error::other)?;
            store::log_event("info", format!("Created shadow copy snapshot {id} for {vol}"));
            Ok(())
        }
        _ => Err(io::Error::other(USAGE)),
    }
}

pub fn normalize_volume(volume: &str) -> Result<String, String> {
    let letter = drive_letter(volume)?;
    Ok(format!("{letter}:\\"))
}

fn drive_letter(volume: &str) -> Result<char, String> {
    let v = volume.trim();
    let bytes = v.as_bytes();
    let drive = match bytes {
        [letter] if letter.is_ascii_alphabetic() => *letter as char,
        [letter, b':'] if letter.is_ascii_alphabetic() => *letter as char,
        [letter, b':', b'\\'] if letter.is_ascii_alphabetic() => *letter as char,
        _ => return Err(format!("invalid drive volume '{volume}'. Use a drive letter like C:\\")),
    };
    Ok(drive.to_ascii_uppercase())
}

pub fn create_snapshot(volume: &str) -> Result<String, String> {
    let letter = drive_letter(volume)?;
    let vol = format!("{letter}:\\");
    if service::is_admin() {
        let id = create_snapshot_now(&vol)?;
        store::log_event("info", format!("Created shadow copy snapshot {id} for {vol}"));
        return Ok(format!("Snapshot created for {vol}: {id}"));
    }
    println!("Windows will now ask for administrator permission.");
    // Pass the bare drive letter (no trailing backslash that would escape the closing quote in CommandLineToArgvW).
    let arg = letter.to_string();
    elevate(&["snapshot", &arg]).map_err(|e| explain(&e))?;
    Ok(format!("Snapshot created for {vol}. Run holdfast rollback list to see it."))
}

fn create_snapshot_now(volume: &str) -> Result<String, String> {
    if !service::is_admin() {
        return Err("administrator rights required".into());
    }
    let out = win::hidden(win::system32(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-Command", SNAPSHOT_SCRIPT])
        .env("HF_VOLUME", volume)
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

pub fn list() -> Result<Vec<Snapshot>, String> {
    let out = win::hidden(win::system32(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-Command", LIST_SCRIPT])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        if err.to_ascii_lowercase().contains("access denied") {
            return Err("administrator rights are needed to list shadow copies".into());
        }
        return Err(if err.is_empty() { "could not query shadow copies".into() } else { err });
    }
    parse_snapshots(&String::from_utf8_lossy(&out.stdout))
}

pub fn parse_snapshots(json: &str) -> Result<Vec<Snapshot>, String> {
    let trimmed = json.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|e| format!("invalid shadow copy list: {e}"))
    } else {
        let one: Snapshot = serde_json::from_str(trimmed).map_err(|e| format!("invalid shadow copy entry: {e}"))?;
        Ok(vec![one])
    }
}

/// Maps an absolute rooted local drive path like `C:\Users\ann\doc.txt` to its path inside a shadow copy device.
pub fn shadow_path(snapshot: &Snapshot, target: &Path) -> Result<PathBuf, String> {
    let dev = snapshot.device_object.trim_end_matches('\\');
    let Some(num) = dev.strip_prefix(SHADOW_PREFIX) else {
        return Err("shadow copy device path is not a valid Volume Shadow Copy".into());
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return Err("shadow copy device identifier is invalid".into());
    }
    let mut comps = target.components();
    let Some(Component::Prefix(prefix)) = comps.next() else {
        return Err("target path must be an absolute path on a local drive".into());
    };
    let target_drive = match prefix.kind() {
        Prefix::Disk(d) | Prefix::VerbatimDisk(d) => (d as char).to_ascii_uppercase(),
        _ => return Err("only local drive paths can be restored from shadow copies".into()),
    };
    // Reject drive-relative paths like `C:foo.txt` (must have a RootDir component right after Prefix).
    if !matches!(comps.next(), Some(Component::RootDir)) {
        return Err("target path must be rooted (e.g. C:\\Users\\...)".into());
    }
    // Fail closed if the snapshot's volume cannot be verified against the target drive letter.
    let snap_vol = normalize_volume(&snapshot.volume)
        .map_err(|_| format!("cannot verify snapshot volume '{}' against {target_drive}:\\", snapshot.volume))?;
    if !snap_vol.starts_with(target_drive) {
        return Err(format!("snapshot is for {snap_vol}, not {target_drive}:\\"));
    }
    let mut rel = PathBuf::new();
    for c in comps {
        match c {
            Component::CurDir => {}
            Component::Normal(part) => rel.push(part),
            Component::RootDir | Component::ParentDir | Component::Prefix(_) => {
                return Err("target path cannot contain '..' or nested prefixes".into());
            }
        }
    }
    let mut full = PathBuf::from(format!("{dev}\\"));
    full.push(rel);
    Ok(full)
}

pub fn restore_snapshot(snapshot: &Snapshot, target: &Path) -> Result<RestoreSummary, String> {
    let source = shadow_path(snapshot, target)?;
    restore_from_source(&source, target)
}

fn is_reparse_or_symlink(meta: &fs::Metadata) -> bool {
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

/// Validates that no existing ancestor directory along `path` is a symlink, junction, or reparse point.
fn validate_no_reparse_ancestors(path: &Path) -> Result<(), String> {
    let mut cur = PathBuf::new();
    for comp in path.components() {
        cur.push(comp.as_os_str());
        if matches!(comp, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        match fs::symlink_metadata(&cur) {
            Ok(m) if is_reparse_or_symlink(&m) => {
                return Err(format!("refusing to restore through redirected path {}", cur.display()));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(format!("could not inspect {}: {e}", cur.display())),
        }
    }
    Ok(())
}

/// Restores a single file or directory tree from `source` into `dest`, atomically and reversibly.
/// Validates every ancestor against junctions/reparse points, streams file I/O in 64 KB chunks,
/// prunes any redirected subtrees, and requires a durable backup before overwriting changed files.
pub fn restore_from_source(source: &Path, dest: &Path) -> Result<RestoreSummary, String> {
    validate_no_reparse_ancestors(dest)?;
    let meta = fs::symlink_metadata(source)
        .map_err(|e| format!("could not read {} from snapshot: {e}", source.display()))?;
    if is_reparse_or_symlink(&meta) {
        return Err("refusing to restore a symbolic link or reparse point".into());
    }
    let mut summary = RestoreSummary::default();
    if meta.is_file() {
        restore_one_file(source, dest, &mut summary)?;
        return Ok(summary);
    }
    if !meta.is_dir() {
        return Err("snapshot target is neither a file nor a directory".into());
    }
    let mut created = Vec::new();
    // Create and validate the destination root before walking children so deleted/empty roots restore cleanly.
    match fs::symlink_metadata(dest) {
        Ok(m) if is_reparse_or_symlink(&m) || !m.is_dir() => {
            return Err(format!("destination {} is not a regular directory", dest.display()));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let made = dest.parent().map_or(Ok(()), fs::create_dir_all).and_then(|()| create_private_dir(dest));
            made.map_err(|err| format!("could not create {}: {err}", dest.display()))?;
            created.push((source.to_path_buf(), dest.to_path_buf()));
        }
        Err(e) => return Err(format!("could not inspect {}: {e}", dest.display())),
    }

    let mut walker = walkdir::WalkDir::new(source).follow_links(false).into_iter();
    while let Some(next) = walker.next() {
        let entry = match next {
            Ok(e) => e,
            Err(e) => {
                summary.errors.push(format!("walk error: {e}"));
                continue;
            }
        };
        let path = entry.path();
        if entry.metadata().is_ok_and(|m| is_reparse_or_symlink(&m)) || entry.file_type().is_symlink() {
            summary.skipped += 1;
            if entry.file_type().is_dir() {
                walker.skip_current_dir();
            }
            continue;
        }
        let Ok(rel) = path.strip_prefix(source) else { continue };
        if rel.as_os_str().is_empty() {
            continue;
        }
        let out = dest.join(rel);
        if entry.file_type().is_dir() {
            match fs::symlink_metadata(&out) {
                Ok(m) if is_reparse_or_symlink(&m) || !m.is_dir() => {
                    // Prune the entire subtree so descendants never write through a redirected directory.
                    summary.skipped += 1;
                    walker.skip_current_dir();
                    continue;
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if let Err(err) = create_private_dir(&out) {
                        summary.errors.push(format!("could not create {}: {err}", out.display()));
                        walker.skip_current_dir();
                        continue;
                    }
                    created.push((path.to_path_buf(), out));
                }
                Err(e) => {
                    summary.errors.push(format!("could not inspect {}: {e}", out.display()));
                    walker.skip_current_dir();
                    continue;
                }
            }
            continue;
        }
        if entry.file_type().is_file() {
            if guard::ransom::is_untouched_canary(path) {
                summary.skipped += 1;
                continue;
            }
            if let Err(e) = restore_one_file(path, &out, &mut summary) {
                summary.errors.push(e);
            }
        }
    }
    // Last, because the original permissions may not allow adding files.
    for (from, to) in created {
        let copied = vpn::open_folder(&from, 0)
            .and_then(|from| copy_permissions(&from, &vpn::open_folder(&to, WRITE_DAC | WRITE_OWNER)?));
        if let Err(e) = copied {
            summary.errors.push(format!("{} was restored, but only you and administrators can open it: {e}", to.display()));
        }
    }
    Ok(summary)
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir(dir)?;
    vpn::make_folder_private(dir)
}

/// Gives `to` exactly the permissions of `from`, not those of the folder it is in, which may let more people in.
fn copy_permissions(from: &File, to: &File) -> io::Result<()> {
    let parts = DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION;
    let mut len = 0;
    // SAFETY: the buffer is as large as Windows asked for and aligned for pointers, and both handles outlive the calls.
    unsafe {
        GetKernelObjectSecurity(from.as_raw_handle(), parts, std::ptr::null_mut(), 0, &mut len);
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        let descriptor = buf.as_mut_ptr().cast();
        if GetKernelObjectSecurity(from.as_raw_handle(), parts, descriptor, len, &mut len) == 0
            || SetKernelObjectSecurity(to.as_raw_handle(), DACL_SECURITY_INFORMATION, descriptor) == 0
        {
            return Err(io::Error::last_os_error());
        }
        // Only a backup operator may name another owner. The permissions above hold either way.
        SetKernelObjectSecurity(to.as_raw_handle(), OWNER_SECURITY_INFORMATION, descriptor);
    }
    Ok(())
}

fn files_identical(a: &Path, b: &Path) -> io::Result<bool> {
    let (ma, mb) = (fs::symlink_metadata(a)?, fs::symlink_metadata(b)?);
    if is_reparse_or_symlink(&ma) || is_reparse_or_symlink(&mb) || !ma.is_file() || !mb.is_file() {
        return Ok(false);
    }
    if ma.len() != mb.len() {
        return Ok(false);
    }
    let (mut fa, mut fb) = (File::open(a)?, File::open(b)?);
    let (mut ba, mut bb) = (vec![0u8; CHUNK_SIZE], vec![0u8; CHUNK_SIZE]);
    loop {
        let na = fa.read(&mut ba)?;
        let nb = fb.read(&mut bb)?;
        if na != nb || ba[..na] != bb[..nb] {
            return Ok(false);
        }
        if na == 0 {
            return Ok(true);
        }
    }
}

/// Reserves a collision-safe versioned backup path (`<dest>.holdfast-prev`, `-2`, ...).
fn next_backup_path(dest: &Path) -> io::Result<PathBuf> {
    let base = dest.as_os_str().to_os_string();
    for i in 1..=1000u32 {
        let mut cand = base.clone();
        if i == 1 {
            cand.push(".holdfast-prev");
        } else {
            cand.push(format!(".holdfast-prev-{i}"));
        }
        let backup = PathBuf::from(cand);
        if fs::symlink_metadata(&backup).is_err_and(|e| e.kind() == io::ErrorKind::NotFound) {
            return Ok(backup);
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "too many existing backup revisions"))
}

/// An empty file beside `dest` that other users cannot open, not even in the moment before its permissions are set.
fn create_temp(dest: &Path) -> io::Result<(PathBuf, File)> {
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let access = GENERIC_WRITE | FILE_READ_ATTRIBUTES | WRITE_DAC | WRITE_OWNER;
    for attempt in 0..32u32 {
        let tmp = dest.with_extension(format!("hf-restore-{pid}-{nanos:09x}-{attempt}"));
        match OpenOptions::new().write(true).create_new(true).access_mode(access).share_mode(0).open(&tmp) {
            Ok(f) => {
                if let Err(e) = vpn::make_private(&f) {
                    drop(f);
                    let _ = fs::remove_file(&tmp);
                    return Err(e);
                }
                return Ok((tmp, f));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(io::ErrorKind::AlreadyExists, "could not create restore temp file"))
}

/// Streams `source` into a private temp file beside `dest`, then either atomically replaces `dest` via
/// `ReplaceFileW` (preserving NTFS ACLs/metadata and moving the live file + alternate streams intact to a versioned
/// backup) or, when `dest` did not `exist`, moves it into place with the permissions the file had in the snapshot.
/// Fails with `AlreadyExists`, changing nothing, when `dest` was created in the meantime.
fn stream_replace_atomic(source: &Path, dest: &Path, exists: bool) -> io::Result<()> {
    let (tmp, mut out) = create_temp(dest)?;
    let res = (|| {
        let mut inp = File::open(source)?;
        let mut buf = vec![0u8; CHUNK_SIZE];
        loop {
            let n = inp.read(&mut buf)?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n])?;
        }
        out.sync_all()?;
        if !exists {
            copy_permissions(&inp, &out)?;
        }
        drop(out);
        if exists {
            let dst_w = win::wide(dest);
            let tmp_w = win::wide(&tmp);
            // Chosen only now, because ReplaceFileW overwrites a backup that appeared during the copy.
            let bak_w = win::wide(next_backup_path(dest)?);
            // SAFETY: all wide buffers are null-terminated and outlive the call.
            let ok = unsafe {
                ReplaceFileW(
                    dst_w.as_ptr(),
                    tmp_w.as_ptr(),
                    bak_w.as_ptr(),
                    REPLACEFILE_WRITE_THROUGH,
                    std::ptr::null(),
                    std::ptr::null(),
                )
            };
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
        } else {
            // Not fs::rename, which replaces. The full path from Windows also works beyond 260 characters.
            let from = fs::canonicalize(&tmp)?;
            let to = win::wide(from.with_file_name(dest.file_name().ok_or(io::ErrorKind::InvalidInput)?));
            // SAFETY: both strings end in zero and outlive the call.
            if unsafe { MoveFileExW(win::wide(&from).as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn restore_one_file(source: &Path, dest: &Path, summary: &mut RestoreSummary) -> Result<(), String> {
    restore_with(source, dest, summary, stream_replace_atomic)
}

/// `replace` is a parameter so that tests can create `dest` at the worst moment.
fn restore_with(
    source: &Path,
    dest: &Path,
    summary: &mut RestoreSummary,
    replace: impl Fn(&Path, &Path, bool) -> io::Result<()>,
) -> Result<(), String> {
    let mut retries = 3;
    loop {
        let exists = match fs::symlink_metadata(dest) {
            Ok(m) => {
                if is_reparse_or_symlink(&m) || !m.is_file() {
                    summary.skipped += 1;
                    return Ok(());
                }
                match files_identical(source, dest) {
                    Ok(true) => {
                        summary.unchanged += 1;
                        return Ok(());
                    }
                    Ok(false) => {}
                    Err(e) => return Err(format!("could not compare {}: {e}", dest.display())),
                }
                true
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if let Some(parent) = dest.parent() {
                    validate_no_reparse_ancestors(parent)?;
                    fs::create_dir_all(parent).map_err(|e| format!("could not create {}: {e}", parent.display()))?;
                }
                false
            }
            Err(e) => return Err(format!("could not inspect existing {}: {e}", dest.display())),
        };
        match replace(source, dest, exists) {
            Ok(()) => {
                summary.restored += 1;
                return Ok(());
            }
            // Something created it during the copy. Looked at again, so that file is backed up like any other.
            Err(e) if !exists && e.kind() == io::ErrorKind::AlreadyExists && retries > 0 => retries -= 1,
            Err(e) => return Err(format!("could not restore {}: {e}", dest.display())),
        }
    }
}

fn explain(e: &io::Error) -> String {
    match e.raw_os_error().map(|c| c as u32) {
        Some(ERROR_CANCELLED) => "the administrator prompt was declined, so no snapshot was created".into(),
        Some(ERROR_ACCESS_DENIED) => "Windows refused administrator access".into(),
        Some(ERROR_GEN_FAILURE) => "creating the snapshot failed. Holdfast's activity list has the details".into(),
        _ => e.to_string(),
    }
}

fn elevated_params(args: &[&str]) -> String {
    let quoted: String = args.iter().map(|a| format!("\"{a}\" ")).collect();
    format!("rollback {quoted}{ELEVATED}")
}

fn elevate(args: &[&str]) -> io::Result<()> {
    let full = elevated_params(args);
    let (verb, exe, params) = (win::wide("runas"), win::wide(std::env::current_exe()?), win::wide(full));
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    info.lpVerb = verb.as_ptr();
    info.lpFile = exe.as_ptr();
    info.lpParameters = params.as_ptr();
    let mut code = 0;
    // SAFETY: strings outlive the call; handle is checked, waited on, and closed here.
    unsafe {
        if ShellExecuteExW(&mut info) == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.hProcess.is_null() {
            return Err(io::Error::from_raw_os_error(ERROR_GEN_FAILURE as i32));
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        let read = GetExitCodeProcess(info.hProcess, &mut code);
        let err = io::Error::last_os_error();
        CloseHandle(info.hProcess);
        if read == 0 {
            return Err(err);
        }
    }
    if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_empty_single_and_multiple_snapshots() {
        assert!(parse_snapshots("").unwrap().is_empty());
        assert!(parse_snapshots("[]").unwrap().is_empty());
        let one = r#"{"id":"{A}","device_object":"\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1","volume":"C:\\","created":"2026-12-29 18:00:00"}"#;
        let parsed = parse_snapshots(one).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].id, "{A}");
        assert_eq!(parsed[0].volume, "C:\\");
        let two = format!("[{one},{one}]");
        assert_eq!(parse_snapshots(&two).unwrap().len(), 2);
        assert!(parse_snapshots("{bad json").is_err());
    }

    #[test]
    fn maps_and_validates_shadow_paths() {
        let snap = Snapshot {
            id: "{1}".into(),
            device_object: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7".into(),
            volume: r"C:\".into(),
            created: "2026-12-29 18:00:00".into(),
        };
        assert_eq!(
            shadow_path(&snap, Path::new(r"C:\Users\ann\Documents\report.docx")).unwrap(),
            PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7\Users\ann\Documents\report.docx")
        );
        // Reject wrong drive, drive-relative path, traversal, UNC, unverified volume GUID, and non-digit shadow id.
        assert!(shadow_path(&snap, Path::new(r"D:\Users\ann\doc.txt")).is_err());
        assert!(shadow_path(&snap, Path::new(r"C:relative.txt")).is_err());
        assert!(shadow_path(&snap, Path::new(r"C:\Users\..\Windows\win.ini")).is_err());
        assert!(shadow_path(&snap, Path::new(r"\\server\share\file.txt")).is_err());
        let guid_snap = Snapshot { volume: r"\\?\Volume{0000}\".into(), ..snap.clone() };
        assert!(shadow_path(&guid_snap, Path::new(r"C:\a.txt")).is_err());
        let bad_dev = Snapshot { device_object: r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7\..\other".into(), ..snap };
        assert!(shadow_path(&bad_dev, Path::new(r"C:\a.txt")).is_err());
    }

    #[test]
    fn normalizes_volume_names_and_uac_args_have_no_trailing_backslash() {
        assert_eq!(normalize_volume("c").unwrap(), "C:\\");
        assert_eq!(normalize_volume("d:").unwrap(), "D:\\");
        assert_eq!(normalize_volume("C:\\").unwrap(), "C:\\");
        assert!(normalize_volume("C:\\Windows").is_err());
        assert!(normalize_volume("1:\\").is_err());
        let letter = drive_letter("C:\\").unwrap().to_string();
        let params = elevated_params(&["snapshot", &letter]);
        assert!(!params.contains(r#"\""#), "trailing backslash would escape closing quote: {params}");
        assert_eq!(params, "rollback \"snapshot\" \"C\" --elevated");
    }

    #[test]
    fn restores_encrypted_files_prunes_junctions_and_versions_backups() {
        let root = std::env::temp_dir().join(format!("holdfast-rollback-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let snap_dir = root.join("shadow");
        let live_dir = root.join("live");
        let outside = root.join("outside");
        fs::create_dir_all(snap_dir.join("sub")).unwrap();
        fs::create_dir_all(snap_dir.join("linkdir")).unwrap();
        fs::create_dir_all(live_dir.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        fs::write(snap_dir.join("report.txt"), b"original report").unwrap();
        fs::write(snap_dir.join("same.txt"), b"untouched").unwrap();
        fs::write(snap_dir.join("sub\\notes.txt"), b"original notes").unwrap();
        fs::write(snap_dir.join("linkdir\\escape.txt"), b"must never escape").unwrap();
        fs::write(snap_dir.join("passwords.txt"), b"Holdfast canary. Do not edit.").unwrap();

        fs::write(live_dir.join("report.txt"), b"ENCRYPTED GARBAGE 1").unwrap();
        fs::write(live_dir.join("report.txt.holdfast-prev"), b"OLDER BACKUP").unwrap();
        fs::write(live_dir.join("same.txt"), b"untouched").unwrap();
        // Plant a directory junction inside live_dir pointing outside.
        let mut mklink = win::hidden(win::system32("cmd.exe"));
        mklink.args(["/c", "mklink", "/J"]).arg(live_dir.join("linkdir")).arg(&outside);
        assert!(mklink.output().unwrap().status.success());

        let summary = restore_from_source(&snap_dir, &live_dir).unwrap();
        assert_eq!(summary, RestoreSummary { restored: 2, unchanged: 1, skipped: 2, errors: vec![] });
        assert_eq!(fs::read(live_dir.join("report.txt")).unwrap(), b"original report");
        assert_eq!(fs::read(live_dir.join("report.txt.holdfast-prev")).unwrap(), b"OLDER BACKUP");
        assert_eq!(fs::read(live_dir.join("report.txt.holdfast-prev-2")).unwrap(), b"ENCRYPTED GARBAGE 1");
        assert_eq!(fs::read(live_dir.join("sub\\notes.txt")).unwrap(), b"original notes");
        assert!(!outside.join("escape.txt").exists(), "redirected subtree must be pruned completely");
        assert!(!live_dir.join("passwords.txt").exists());
        // Restoring directly into a junction ancestor must fail closed.
        assert!(restore_from_source(&snap_dir.join("report.txt"), &live_dir.join("linkdir\\report.txt")).is_err());

        // Restoring a deleted destination root with nested empty directories must recreate the whole tree.
        let deleted_root = root.join("deleted_target");
        fs::create_dir_all(snap_dir.join("empty_branch\\leaf")).unwrap();
        let res2 = restore_from_source(&snap_dir.join("empty_branch"), &deleted_root).unwrap();
        assert!(res2.errors.is_empty());
        assert!(deleted_root.join("leaf").is_dir());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn only_real_decoys_are_left_out_of_a_folder_restore() {
        let root = std::env::temp_dir().join(format!("holdfast-rollback-names-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let (snap, live) = (root.join("shadow"), root.join("live"));
        fs::create_dir_all(snap.join("decoys")).unwrap();
        assert_eq!(guard::ransom::plant(&snap.join("decoys")).len(), 3);
        // The user's own files, one of them starting with the very text of a decoy.
        let own = [
            ("passwords.txt", "bank: hunter2"),
            ("tax-return-2026.txt", "Holdfast canary. Do not edit. My notes"),
            ("client-contracts.txt", ""),
        ];
        for (name, text) in own {
            fs::write(snap.join(name), text).unwrap();
        }
        let summary = restore_from_source(&snap, &live).unwrap();
        let restored = own.map(|(name, _)| fs::read_to_string(live.join(name)).ok());
        let decoys = fs::read_dir(live.join("decoys")).unwrap().count();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(restored, own.map(|(_, text)| Some(text.to_string())));
        assert_eq!(decoys, 0);
        assert_eq!(summary, RestoreSummary { restored: 3, skipped: 3, ..Default::default() });
    }

    #[test]
    fn a_file_created_during_the_restore_is_backed_up_not_overwritten() {
        let root = std::env::temp_dir().join(format!("holdfast-rollback-race-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let source = root.join("source.txt");
        fs::write(&source, "from the snapshot").unwrap();
        // Restores `name`, which is missing at first, while `create` makes something there after that was checked.
        let race = |name: &str, create: &dyn Fn(&Path)| {
            let (dest, mut summary) = (root.join(name), RestoreSummary::default());
            restore_with(&source, &dest, &mut summary, |source, dest, exists| {
                if !exists {
                    create(dest);
                }
                stream_replace_atomic(source, dest, exists)
            })
            .map(|()| summary)
        };
        let changed = race("new.txt", &|dest| fs::write(dest, "just written").unwrap());
        let same = race("same.txt", &|dest| fs::write(dest, "from the snapshot").unwrap());
        let folder = race("folder.txt", &|dest| fs::create_dir(dest).unwrap());

        let read = |name: &str| fs::read_to_string(root.join(name)).ok();
        let (now, before) = (read("new.txt"), read("new.txt.holdfast-prev"));
        let mut names: Vec<_> = fs::read_dir(&root).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(before.as_deref(), Some("just written"));
        assert_eq!(now.as_deref(), Some("from the snapshot"));
        assert_eq!(changed, Ok(RestoreSummary { restored: 1, ..Default::default() }));
        assert_eq!(same, Ok(RestoreSummary { unchanged: 1, ..Default::default() }));
        assert_eq!(folder, Ok(RestoreSummary { skipped: 1, ..Default::default() }));
        assert_eq!(names, ["folder.txt", "new.txt", "new.txt.holdfast-prev", "same.txt", "source.txt"], "no temp files stay");
    }

    #[test]
    fn missing_files_are_restored_below_very_long_paths() {
        let root = std::env::temp_dir().join(format!("holdfast-rollback-long-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("source.txt"), "deep").unwrap();
        let dest = root.join("d".repeat(120)).join("e".repeat(120)).join("deep.txt");
        assert!(dest.as_os_str().len() > 260);
        let result = restore_from_source(&root.join("source.txt"), &dest);
        let text = fs::read_to_string(&dest).ok();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(result, Ok(RestoreSummary { restored: 1, ..Default::default() }));
        assert_eq!(text.as_deref(), Some("deep"));
    }

    fn permissions(path: &Path) -> String {
        vpn::security(path, DACL_SECURITY_INFORMATION).unwrap()
    }

    /// A folder that everyone may read, and one below it that only this user and Windows may.
    fn open_and_private(name: &str) -> (PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!("holdfast-rollback-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let private = root.join("private");
        fs::create_dir_all(&private).unwrap();
        let grant = win::hidden(win::system32("icacls.exe")).arg(&root).args(["/grant", "*S-1-1-0:(OI)(CI)R"]).output().unwrap();
        assert!(grant.status.success());
        vpn::make_folder_private(&private).unwrap();
        (root, private)
    }

    const EVERYONE: &str = ";;;WD)";

    #[test]
    fn temp_files_are_closed_to_others_before_they_hold_anything() {
        let (root, _) = open_and_private("temp");
        fs::write(root.join("ordinary.txt"), "x").unwrap();
        assert!(permissions(&root.join("ordinary.txt")).contains(EVERYONE), "the folder does let everyone in");
        let (tmp, file) = create_temp(&root.join("report.txt")).unwrap();
        assert_eq!(file.metadata().unwrap().len(), 0);
        let sddl = permissions(&tmp);
        assert!(sddl.starts_with("D:P") && sddl.matches('(').count() == 3 && !sddl.contains(EVERYONE), "{sddl}");
        assert!(File::open(&tmp).is_err(), "nobody else can open it while it is written");
        drop(file);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn restored_files_keep_their_own_permissions() {
        let (root, snap) = open_and_private("permissions");
        fs::create_dir(snap.join("sub")).unwrap();
        fs::write(snap.join("inherits.txt"), "secret").unwrap();
        fs::write(snap.join("sub\\own.txt"), "secret").unwrap();
        vpn::make_private(&OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES | WRITE_DAC).open(snap.join("sub\\own.txt")).unwrap()).unwrap();

        // Deleted since, so there is nothing to take the permissions from but the snapshot.
        let live = root.join("live");
        assert_eq!(restore_from_source(&snap, &live).unwrap(), RestoreSummary { restored: 2, ..Default::default() });
        let entries = |sddl: String| sddl[sddl.find('(').unwrap()..].to_owned();
        for name in ["", "sub", "inherits.txt", "sub\\own.txt"] {
            let (was, is) = (permissions(&snap.join(name)), permissions(&live.join(name)));
            assert!(!is.contains(EVERYONE), "{name}: {is}");
            assert_eq!(entries(was).replace("ID", ""), entries(is).replace("ID", ""), "{name}");
        }
        assert_eq!(fs::read(live.join("inherits.txt")).unwrap(), b"secret");

        // Still there: it keeps the permissions it has now, and so does the backup.
        fs::write(snap.join("changed.txt"), "original").unwrap();
        let changed = live.join("changed.txt");
        fs::write(&changed, "encrypted").unwrap();
        vpn::make_private(&OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES | WRITE_DAC).open(&changed).unwrap()).unwrap();
        let before = entries(permissions(&changed));
        restore_from_source(&snap.join("changed.txt"), &changed).unwrap();
        assert_eq!(fs::read(&changed).unwrap(), b"original");
        assert_eq!(entries(permissions(&changed)), before);
        assert_eq!(entries(permissions(&live.join("changed.txt.holdfast-prev"))), before);

        // One that everyone could read stays that way.
        fs::write(root.join("shared.txt"), "shared").unwrap();
        restore_from_source(&root.join("shared.txt"), &live.join("shared.txt")).unwrap();
        assert!(permissions(&live.join("shared.txt")).contains(EVERYONE));
        fs::remove_dir_all(&root).unwrap();
    }
}
