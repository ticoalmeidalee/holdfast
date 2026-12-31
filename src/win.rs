//! The few Windows calls the standard library does not cover.
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;
use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessCommandLineInformation};
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE, UNICODE_STRING};
use windows_sys::Win32::Security::WinTrust::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;

pub fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain([0]).collect()
}

/// True when the file carries a valid embedded signature from a publisher Windows trusts.
pub fn is_signed(path: &Path) -> bool {
    let file = wide(path);
    let mut info: WINTRUST_FILE_INFO = unsafe { std::mem::zeroed() };
    info.cbStruct = size_of::<WINTRUST_FILE_INFO>() as u32;
    info.pcwszFilePath = file.as_ptr();
    let mut data: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    data.cbStruct = size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    data.Anonymous.pFile = &mut info;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: every pointer refers to a local that outlives both calls.
    unsafe {
        let status = WinVerifyTrust(INVALID_HANDLE_VALUE as _, &mut action, &mut data as *mut _ as _);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(INVALID_HANDLE_VALUE as _, &mut action, &mut data as *mut _ as _);
        status == 0
    }
}

pub fn process_ids() -> Vec<u32> {
    let mut ids = Vec::new();
    // SAFETY: the snapshot handle is checked, used and closed here.
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return ids;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snap, &mut entry);
        while more != 0 {
            ids.push(entry.th32ProcessID);
            more = Process32NextW(snap, &mut entry);
        }
        CloseHandle(snap);
    }
    ids
}

/// An open handle pins the process, so its id cannot be reused between scanning and stopping it.
pub struct Process(windows_sys::Win32::Foundation::HANDLE);

// SAFETY: a process handle may be used and closed from any thread.
unsafe impl Send for Process {}
unsafe impl Sync for Process {}

impl Process {
    pub fn open(pid: u32) -> Option<Self> {
        let full = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE;
        // Programs running as administrator cannot be stopped from here, but can still be checked and reported.
        [full, PROCESS_QUERY_LIMITED_INFORMATION].into_iter().find_map(|access| {
            let h = unsafe { OpenProcess(access, 0, pid) };
            (!h.is_null()).then_some(Self(h))
        })
    }
    pub fn path(&self) -> Option<PathBuf> {
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let ok = unsafe { QueryFullProcessImageNameW(self.0, 0, buf.as_mut_ptr(), &mut len) };
        (ok != 0).then(|| OsString::from_wide(&buf[..len as usize]).into())
    }
    /// The text the process was started with. Gone once the process has ended.
    pub fn command_line(&self) -> Option<String> {
        // Room for the longest command line. Made of u64, because Windows puts a structure with a pointer first.
        let mut buf = vec![0u64; (size_of::<UNICODE_STRING>() + 65536) / 8];
        let size = (buf.len() * 8) as u32;
        // SAFETY: on success the buffer starts with a UNICODE_STRING whose text lies in that same buffer.
        unsafe {
            let out = buf.as_mut_ptr();
            if NtQueryInformationProcess(self.0, ProcessCommandLineInformation, out as _, size, &mut 0) != 0 {
                return None;
            }
            let text = &*(out as *const UNICODE_STRING);
            if text.Buffer.is_null() {
                return None;
            }
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(text.Buffer, text.Length as usize / 2)))
        }
    }
    /// How long ago the process started.
    pub fn age(&self) -> Option<Duration> {
        let [mut created, mut exited, mut kernel, mut user, mut now] = [FILETIME::default(); 5];
        // SAFETY: every pointer refers to a local that outlives both calls.
        let ok = unsafe {
            GetSystemTimeAsFileTime(&mut now);
            GetProcessTimes(self.0, &mut created, &mut exited, &mut kernel, &mut user)
        };
        let ticks = |t: FILETIME| (t.dwHighDateTime as u64) << 32 | t.dwLowDateTime as u64;
        // Windows counts in steps of 100 nanoseconds.
        (ok != 0).then(|| Duration::from_nanos(ticks(now).saturating_sub(ticks(created)) * 100))
    }
    /// Stops the process and waits briefly so its file is released.
    pub fn kill(&self) -> bool {
        unsafe { TerminateProcess(self.0, 1) != 0 && WaitForSingleObject(self.0, 3000) == 0 }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

pub fn fixed_drives() -> Vec<PathBuf> {
    const DRIVE_FIXED: u32 = 3;
    let mask = unsafe { GetLogicalDrives() };
    (0..26u8)
        .filter(|i| mask & (1 << i) != 0)
        .map(|i| format!("{}:\\", (b'A' + i) as char))
        .filter(|d| unsafe { GetDriveTypeW(wide(d).as_ptr()) } == DRIVE_FIXED)
        .map(PathBuf::from)
        .collect()
}

/// Scans must not slow down whatever the user is doing.
pub fn lower_priority() {
    unsafe { SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS) };
}

/// A command that never flashes a console window.
pub fn hidden(program: impl AsRef<OsStr>) -> Command {
    use std::os::windows::process::CommandExt;
    let mut c = Command::new(program);
    c.creation_flags(CREATE_NO_WINDOW);
    c
}

/// ClamAV and the guard outlive the command that starts them. If they inherited its output pipe,
/// whatever reads that pipe would wait forever.
pub fn keep_output_private() {
    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};
    for id in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        unsafe { SetHandleInformation(GetStdHandle(id), HANDLE_FLAG_INHERIT, 0) };
    }
}

/// Full path, so a planted curl.exe or reg.exe next to Holdfast is never run.
pub fn system32(exe: &str) -> PathBuf {
    windows_dir().join("System32").join(exe)
}

pub fn windows_dir() -> PathBuf {
    std::env::var_os("SystemRoot").map_or_else(|| r"C:\Windows".into(), PathBuf::from)
}

/// Asks Windows itself. A user can change environment variables, which must not steer an administrator's copy.
pub fn known_folder(id: &windows_sys::core::GUID) -> io::Result<PathBuf> {
    let mut path = std::ptr::null_mut();
    // SAFETY: on success Windows returns a string that ends in zero, which is copied and then freed.
    unsafe {
        let result = SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut path);
        let found = (result == 0).then(|| {
            let len = (0..).take_while(|&i| *path.add(i) != 0).count();
            OsString::from_wide(std::slice::from_raw_parts(path, len)).into()
        });
        CoTaskMemFree(path as _);
        found.ok_or_else(|| io::Error::from_raw_os_error(result))
    }
}

/// The change journal number of the open file. NTFS moves it on every write and programs cannot set it back,
/// so unlike the modified time it shows any rewrite. Errors on drives without one (FAT, USB sticks).
/// shortcut: with the journal deleted (admin only) writes stop moving it, so keys fall back to size, times and ends.
pub fn file_usn(file: &File) -> io::Result<i64> {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{FSCTL_READ_FILE_USN_DATA, USN_RECORD_V2};
    // The record is followed by the file name, which is not needed but must fit.
    let mut buf = [0u64; 128];
    let mut got = 0u32;
    // SAFETY: the output buffer is valid for its stated size and outlives the call.
    let ok = unsafe {
        DeviceIoControl(file.as_raw_handle(), FSCTL_READ_FILE_USN_DATA, std::ptr::null(), 0, buf.as_mut_ptr().cast(), size_of_val(&buf) as u32, &mut got, std::ptr::null_mut())
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a successful call wrote at least a version 2 record header at the start of the 8-aligned buffer.
    let record = unsafe { &*(buf.as_ptr() as *const USN_RECORD_V2) };
    if (got as usize) < size_of::<USN_RECORD_V2>() || record.MajorVersion != 2 {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "no change journal"));
    }
    Ok(record.Usn)
}

/// Deletes the file that is open, whatever its path leads to by now. The file must be open with DELETE access.
pub fn delete_open(file: &File) -> io::Result<()> {
    let flags = FILE_DISPOSITION_FLAG_DELETE
        | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
        | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE;
    let new = FILE_DISPOSITION_INFO_EX { Flags: flags };
    // Drives without NTFS, such as USB sticks, only know the older request.
    let old = FILE_DISPOSITION_INFO { DeleteFile: true };
    let h = file.as_raw_handle();
    // SAFETY: each structure matches the class and size given with it.
    let ok = unsafe {
        SetFileInformationByHandle(h, FileDispositionInfoEx, &new as *const _ as _, size_of_val(&new) as u32) != 0
            || SetFileInformationByHandle(h, FileDispositionInfo, &old as *const _ as _, size_of_val(&old) as u32) != 0
    };
    if ok { Ok(()) } else { Err(io::Error::last_os_error()) }
}

pub fn starts_with_ignore_case(path: &Path, base: &Path) -> bool {
    let lower = |p: &Path| PathBuf::from(p.to_string_lossy().to_lowercase());
    lower(path).starts_with(lower(base))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;
    #[test]
    fn deleting_an_open_file_spares_whatever_took_its_place() {
        let root = std::env::temp_dir().join(format!("holdfast-delete-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let (path, moved) = (root.join("a.bin"), root.join("b.bin"));
        std::fs::write(&path, "threat").unwrap();
        let mut perms = path.metadata().unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&path, perms).unwrap();
        let open = File::options().access_mode(FILE_GENERIC_READ | DELETE).open(&path).unwrap();
        std::fs::rename(&path, &moved).unwrap();
        std::fs::write(&path, "important").unwrap();
        delete_open(&open).unwrap();
        drop(open);
        assert!(!moved.exists(), "read-only files go too");
        assert_eq!(std::fs::read(&path).unwrap(), b"important");
        std::fs::remove_dir_all(&root).unwrap();
    }
}

/// Sets a text value under HKEY_CURRENT_USER, creating the key. Returns whether Windows took it.
pub fn set_user_string(key: &str, name: &str, value: &str) -> bool {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, REG_SZ, RegSetKeyValueW};
    let data = wide(value);
    // SAFETY: all three strings end in zero, and the size covers the value with its terminator.
    unsafe { RegSetKeyValueW(HKEY_CURRENT_USER, wide(key).as_ptr(), wide(name).as_ptr(), REG_SZ, data.as_ptr().cast(), (data.len() * 2) as u32) == 0 }
}

/// Deletes a key under HKEY_CURRENT_USER with everything in it. A key that is already gone counts as done.
pub fn delete_user_key(key: &str) -> bool {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RegDeleteTreeW};
    // SAFETY: the string ends in zero.
    matches!(unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, wide(key).as_ptr()) }, 0 | 2)
}
