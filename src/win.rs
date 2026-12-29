//! The few Windows calls the standard library does not cover.
use std::ffi::{OsStr, OsString};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Security::WinTrust::*;
use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::Threading::*;

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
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

pub fn starts_with_ignore_case(path: &Path, base: &Path) -> bool {
    let lower = |p: &Path| PathBuf::from(p.to_string_lossy().to_lowercase());
    lower(path).starts_with(lower(base))
}
