//! Where Holdfast keeps its files, and crash-safe ways to write them.
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::ptr::{null, null_mut};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Ends the program when the folder is unsafe: carrying on would put private files there, and falling back from
/// HOLDFAST_DATA to the normal folder would act on data the caller meant to leave alone.
pub fn data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("HOLDFAST_DATA") {
        return checked_override(Path::new(&dir)).unwrap_or_else(|e| {
            eprintln!("Error: HOLDFAST_DATA cannot be used: {e}");
            std::process::exit(2);
        });
    }
    // Checked once, so that a passing error cannot end the guard hours after it started.
    static DEFAULT: OnceLock<PathBuf> = OnceLock::new();
    let dir = DEFAULT.get_or_init(|| {
        default_dir(std::env::var_os("LOCALAPPDATA")).unwrap_or_else(|e| {
            eprintln!("Error: Holdfast's data folder cannot be used: {e}");
            std::process::exit(2);
        })
    });
    let _ = fs::create_dir_all(dir);
    dir.clone()
}

/// The checks of `checked_override`, except that links above the folder are fine: Windows chose that place, and some
/// people move their profile to another drive with a link.
fn default_dir(local: Option<OsString>) -> io::Result<PathBuf> {
    let local = local.map(PathBuf::from).filter(|p| p.is_absolute()).ok_or_else(|| {
        io::Error::other(r"LOCALAPPDATA is not set to a full path. Set it to your AppData\Local folder, or HOLDFAST_DATA to a private folder")
    })?;
    let dir = local.join("Holdfast");
    refuse_link(&dir)?;
    create_own(&dir)?;
    Ok(dir)
}

/// Creates the folder if needed. It must belong to the current user and not be reached through any link.
fn checked_override(dir: &Path) -> io::Result<PathBuf> {
    let dir = std::path::absolute(dir)?;
    // Before creating anything, so that nothing is made on the far side of a link.
    refuse_links(&dir)?;
    create_own(&dir)?;
    Ok(dir)
}

fn create_own(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", dir.display())))?;
    if !is_own(dir)? {
        return Err(io::Error::other(format!("{} does not belong to the current user", dir.display())));
    }
    Ok(())
}

/// Fails when the path, or any folder above it, is a link. Parts that do not exist yet are fine.
pub fn refuse_links(path: &Path) -> io::Result<()> {
    path.ancestors().try_for_each(refuse_link)
}

fn refuse_link(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
            Err(io::Error::other(format!("{} is a link to another place", path.display())))
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            Err(io::Error::new(e.kind(), format!("{} could not be checked: {e}", path.display())))
        }
        _ => Ok(()),
    }
}

/// True when the owner is the current user or the Administrators group, which Windows makes the owner of what a program
/// running as administrator creates. The same user's normal programs must accept that folder too.
fn is_own(dir: &Path) -> io::Result<bool> {
    let check = |ok: i32| if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) };
    let path = crate::win::wide(dir);
    let (mut len, mut owner, mut defaulted, mut token) = (0, null_mut(), 0, null_mut());
    // SAFETY: each buffer has the size Windows asked for, is aligned for pointers, and outlives the SID inside it.
    unsafe {
        GetFileSecurityW(path.as_ptr(), OWNER_SECURITY_INFORMATION, null_mut(), 0, &mut len);
        let mut descriptor = vec![0u64; (len as usize).div_ceil(8)];
        let descriptor = descriptor.as_mut_ptr().cast();
        check(GetFileSecurityW(path.as_ptr(), OWNER_SECURITY_INFORMATION, descriptor, len, &mut len))?;
        check(GetSecurityDescriptorOwner(descriptor, &mut owner, &mut defaulted))?;
        if owner.is_null() {
            return Ok(false);
        }
        if IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0 {
            return Ok(true);
        }
        check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token))?;
        let mut len = 0;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut len);
        let mut info = vec![0u64; (len as usize).div_ceil(8)];
        let read = check(GetTokenInformation(token, TokenUser, info.as_mut_ptr().cast(), len, &mut len));
        CloseHandle(token);
        read?;
        // The answer starts with a pointer to the SID.
        Ok(EqualSid(owner, *info.as_ptr().cast::<PSID>()) != 0)
    }
}

/// Encrypts for the current Windows account, with an integrity check. The service's account is SYSTEM.
pub fn protect(data: &[u8]) -> io::Result<Vec<u8>> {
    dpapi(data, true)
}

/// Fails for data that was altered or that another account protected.
pub fn unprotect(data: &[u8]) -> io::Result<Vec<u8>> {
    dpapi(data, false)
}

fn dpapi(data: &[u8], protect: bool) -> io::Result<Vec<u8>> {
    let len = u32::try_from(data.len()).map_err(io::Error::other)?;
    let input = CRYPT_INTEGER_BLOB { cbData: len, pbData: data.as_ptr() as _ };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: null_mut() };
    // SAFETY: Windows only reads the input. The output it allocates is copied, then freed once.
    unsafe {
        let ok = if protect {
            CryptProtectData(&input, null(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&input, null_mut(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        let result = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData.cast());
        Ok(result)
    }
}

// Declared here because windows-sys has it behind a feature that nothing else in Holdfast needs.
#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16, revision: u32, descriptor: *mut PSECURITY_DESCRIPTOR, size: *mut u32,
    ) -> i32;
}

/// Lets only SYSTEM and administrators read or change the file, whatever its folder allows. Its owner, normally the
/// administrators too, may otherwise just move or delete it, which `write_new` needs, and not change the permissions.
pub fn restrict_to_admins(path: &Path) -> io::Result<()> {
    let (path, sddl) = (crate::win::wide(path), crate::win::wide("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x110080;;;OW)"));
    let mut descriptor = null_mut();
    // SAFETY: both strings end in zero, and the descriptor is freed after its only use.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut descriptor, null_mut()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let parts = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        let ok = SetFileSecurityW(path.as_ptr(), parts, descriptor);
        let error = io::Error::last_os_error();
        LocalFree(descriptor);
        if ok == 0 { Err(error) } else { Ok(()) }
    }
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Write to an exclusive temp file (`create_new`), flush to disk, then rename, so a crash never leaves half a file
/// and a pre-planted temp path can never be truncated or redirected.
pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    write_new(path, data, false)
}

/// Like `write_atomic`, for a file that only SYSTEM and administrators may open. Closed off before it holds anything.
pub fn write_atomic_admin_only(path: &Path, data: &[u8]) -> io::Result<()> {
    write_new(path, data, true)
}

fn write_new(path: &Path, data: &[u8], admin_only: bool) -> io::Result<()> {
    static N: AtomicU32 = AtomicU32::new(0);
    let pid = std::process::id();
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    if admin_only {
        // Nobody can open it in the moment before its permissions are set.
        options.share_mode(0);
    }
    let mut created = None;
    for attempt in 0..32u32 {
        let seq = N.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("tmp-{pid}-{nanos:09x}-{seq}-{attempt}"));
        match options.open(&tmp) {
            Ok(f) => {
                created = Some((tmp, f));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let (tmp, mut f) = created.ok_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "could not create unique temp file"))?;
    let result = (|| {
        if admin_only {
            restrict_to_admins(&tmp)?;
        }
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub use holdfast_core::{Hash, parse_hashes};

pub fn hex(h: &[u8]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// Waits for the lock, which Windows lets go of when the file is closed or the program ends.
pub fn lock(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
    file.lock()?;
    Ok(file)
}

/// Only a list that does not exist is empty.
fn read_hashes(path: &Path) -> io::Result<HashSet<Hash>> {
    match fs::read_to_string(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(HashSet::new()),
        text => Ok(parse_hashes(&text?)),
    }
}

/// The named list in the data folder.
pub fn read_list(name: &str) -> io::Result<HashSet<Hash>> {
    read_hashes(&data_dir().join(name))
}

#[cfg(test)]
pub fn load_hashes(name: &str) -> HashSet<Hash> {
    read_list(name).unwrap()
}

pub fn add_hashes(name: &str, new: impl IntoIterator<Item = Hash>) -> io::Result<usize> {
    add_hashes_to(&data_dir().join(name), new)
}

fn add_hashes_to(path: &Path, new: impl IntoIterator<Item = Hash>) -> io::Result<usize> {
    let _lock = lock(&path.with_extension("lock"))?;
    let mut all = read_hashes(path).map_err(|e| {
        io::Error::new(e.kind(), format!("{} could not be read, so it was left as it is: {e}", path.display()))
    })?;
    all.extend(new);
    let text: String = all.iter().map(|h| hex(h) + "\n").collect();
    write_atomic(path, text.as_bytes())?;
    Ok(all.len())
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Event {
    pub time: u64,
    /// "blocked", "warning" or "info"
    pub kind: String,
    pub text: String,
}

pub fn log_event(kind: &str, text: impl Into<String>) {
    let path = data_dir().join("events.jsonl");
    if fs::metadata(&path).is_ok_and(|m| m.len() > 2_000_000) {
        let _ = fs::rename(&path, path.with_extension("old.jsonl"));
    }
    let event = Event { time: now(), kind: kind.into(), text: text.into() };
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all((serde_json::to_string(&event).unwrap() + "\n").as_bytes());
    }
}

/// Newest first.
pub fn recent_events(max: usize) -> Vec<Event> {
    let text = fs::read_to_string(data_dir().join("events.jsonl")).unwrap_or_default();
    text.lines().rev().filter_map(|l| serde_json::from_str(l).ok()).take(max).collect()
}

/// Makes protected data name a master key this account does not have, which is what another account's data looks like.
#[cfg(test)]
pub fn for_another_account(mut sealed: Vec<u8>) -> Vec<u8> {
    // The key's id follows the version (4 bytes), the provider (16) and the key version (4).
    sealed[24..40].iter_mut().for_each(|b| *b ^= 0x5A);
    sealed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_data_folder_that_is_a_link_or_someone_elses_is_refused() {
        let root = std::env::temp_dir().join(format!("holdfast-override-{}", std::process::id()));
        let (real, link) = (root.join("real"), root.join("link"));
        assert_eq!(checked_override(&real).unwrap(), real, "a fresh folder of this user is accepted");
        assert!(real.is_dir());
        let made = crate::win::hidden(crate::win::system32("cmd.exe"))
            .args(["/c", "mklink", "/J"]).arg(&link).arg(&real).output().unwrap();
        assert!(made.status.success());
        let (at_link, below_link) = (checked_override(&link), checked_override(&link.join("data")));
        let made_below = real.join("data").exists();
        // TrustedInstaller owns it.
        let foreign = checked_override(&crate::win::windows_dir().join("System32"));
        let file = root.join("file");
        fs::write(&file, "x").unwrap();
        let not_a_folder = checked_override(&file);
        fs::remove_dir(&link).unwrap();
        fs::remove_dir_all(&root).unwrap();
        assert!(at_link.unwrap_err().to_string().contains("is a link"));
        assert!(below_link.unwrap_err().to_string().contains("is a link"));
        assert!(!made_below, "refused before anything was created");
        assert!(foreign.unwrap_err().to_string().contains("does not belong"));
        assert!(not_a_folder.is_err() && checked_override(Path::new("")).is_err());
    }

    #[test]
    fn the_default_data_folder_is_checked_too() {
        for missing in [None, Some("".into()), Some("relative".into())] {
            let error = default_dir(missing).unwrap_err().to_string();
            assert!(error.contains("LOCALAPPDATA") && error.contains("HOLDFAST_DATA"), "says what to do: {error}");
        }
        let root = std::env::temp_dir().join(format!("holdfast-default-{}", std::process::id()));
        let (real, local, moved) = (root.join("real"), root.join("local"), root.join("moved"));
        fs::create_dir_all(&real).unwrap();
        fs::create_dir_all(&local).unwrap();
        for (link, target) in [(local.join("Holdfast"), &real), (moved.clone(), &real)] {
            let made = crate::win::hidden(crate::win::system32("cmd.exe"))
                .args(["/c", "mklink", "/J"]).arg(link).arg(target).output().unwrap();
            assert!(made.status.success());
        }
        let linked = default_dir(Some(local.clone().into()));
        fs::remove_dir(local.join("Holdfast")).unwrap();
        let fresh = default_dir(Some(local.clone().into()));
        let moved_profile = default_dir(Some(moved.clone().into()));
        // Stands in for a folder that cannot be created.
        fs::write(root.join("file"), "x").unwrap();
        let blocked = default_dir(Some(root.join("file").into()));
        fs::remove_dir(&moved).unwrap();
        fs::remove_dir_all(&root).unwrap();
        assert!(linked.unwrap_err().to_string().contains("is a link"));
        assert_eq!(fresh.unwrap(), local.join("Holdfast"));
        assert_eq!(moved_profile.unwrap(), moved.join("Holdfast"), "a profile on another drive");
        assert!(blocked.is_err());
        // TrustedInstaller owns the first. The second belongs to the Administrators group, as does a data folder that a
        // command run as administrator created.
        let windows = crate::win::windows_dir();
        assert!(create_own(&windows.join("System32")).unwrap_err().to_string().contains("does not belong"));
        assert!(is_own(&windows.join("Installer")).unwrap());
    }

    #[test]
    fn protected_data_opens_only_unaltered_and_for_its_own_account() {
        let sealed = protect(b"--token=secret").unwrap();
        assert!(!sealed.windows(6).any(|w| w == b"secret"));
        assert_eq!(unprotect(&sealed).unwrap(), b"--token=secret");
        let mut altered = sealed.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert!(unprotect(&altered).is_err());
        assert!(unprotect(&sealed[..sealed.len() - 1]).is_err() && unprotect(b"").is_err());
        assert!(unprotect(&for_another_account(sealed)).is_err());
    }

    #[test]
    fn an_unreadable_hash_list_is_an_error_and_is_kept() {
        let root = std::env::temp_dir().join(format!("holdfast-unreadable-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let list = root.join("list.txt");
        assert_eq!(add_hashes_to(&list, [[1; 32]]).unwrap(), 1, "a missing list starts empty");
        let good = fs::read(&list).unwrap();

        // Another program has it open and shares nothing.
        let held = OpenOptions::new().read(true).share_mode(0).open(&list).unwrap();
        assert!(read_hashes(&list).is_err() && add_hashes_to(&list, [[2; 32]]).is_err());
        drop(held);
        assert_eq!(fs::read(&list).unwrap(), good);

        let damaged = [&good[..], b"\xff\xfe"].concat();
        fs::write(&list, &damaged).unwrap();
        assert!(read_hashes(&list).is_err() && add_hashes_to(&list, [[2; 32]]).is_err());
        assert_eq!(fs::read(&list).unwrap(), damaged);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn hashes_added_at_the_same_time_are_all_kept() {
        let root = std::env::temp_dir().join(format!("holdfast-together-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let list = root.join("list.txt");
        std::thread::scope(|s| {
            for t in 0..8 {
                let list = &list;
                s.spawn(move || {
                    for i in 0..5 {
                        add_hashes_to(list, [[t * 5 + i; 32]]).unwrap();
                    }
                });
            }
        });
        let found = read_hashes(&list).unwrap();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(found, (0..40).map(|i| [i; 32]).collect());
    }

    #[test]
    fn hashes_are_read_from_csv_and_nothing_else_is() {
        let sha256 = "ab".repeat(32);
        let sha3_384 = "cd".repeat(48);
        let csv = format!("\"2026-01-01\", \"{sha256}\", \"{}\", \"{sha3_384}\"\n# note", "ef".repeat(16));
        assert_eq!(parse_hashes(&csv), HashSet::from([[0xab; 32]]));
    }
}
