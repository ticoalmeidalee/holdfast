//! Installs, removes, and reports status for Holdfast's Windows AMSI provider (`holdfast_amsi.dll`).
use crate::{service, store, win};
use std::fs;
use std::io;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, ERROR_CANCELLED, ERROR_GEN_FAILURE, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, RegCloseKey, RegOpenKeyExW};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};

pub const CLSID: &str = "{8F4B9E21-6C3D-4A7E-9B12-4D8F0E5A3C61}";
const DLL_NAME: &str = "holdfast_amsi.dll";
const ELEVATED: &str = "--elevated";
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
const USAGE: &str = "use holdfast amsi install, uninstall or status";

pub fn installed_dll() -> io::Result<PathBuf> {
    Ok(win::known_folder(&FOLDERID_ProgramFiles)?.join("Holdfast").join(DLL_NAME))
}

fn clsid_key() -> String {
    format!(r"HKLM\SOFTWARE\Classes\CLSID\{CLSID}")
}

fn provider_key() -> String {
    format!(r"HKLM\SOFTWARE\Microsoft\AMSI\Providers\{CLSID}")
}

fn key_exists(subkey: &str) -> bool {
    let wide = win::wide(subkey);
    let mut key = std::ptr::null_mut();
    // SAFETY: wide is null-terminated; handle is closed when opened.
    unsafe {
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide.as_ptr(), 0, KEY_QUERY_VALUE, &mut key) == ERROR_SUCCESS {
            RegCloseKey(key);
            true
        } else {
            false
        }
    }
}

pub fn is_installed() -> bool {
    let Ok(dll) = installed_dll() else { return false };
    dll.is_file()
        && key_exists(&format!(r"SOFTWARE\Microsoft\AMSI\Providers\{CLSID}"))
        && key_exists(&format!(r"SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32"))
}

pub fn status() -> String {
    if is_installed() {
        "AMSI script shield is installed (scans PowerShell, WSH, VBA and .NET in memory).".into()
    } else {
        "AMSI script shield is not installed. Run holdfast amsi install to enable in-memory script blocking.".into()
    }
}

pub fn command(args: &[String]) -> Result<String, String> {
    let mut parts: Vec<&str> = args.iter().map(String::as_str).collect();
    if parts.last() == Some(&ELEVATED) {
        parts.pop();
        let code = work_elevated(&parts).map_or_else(
            |e| {
                store::log_event("warning", format!("AMSI {} failed: {e}", parts.first().unwrap_or(&"")));
                e.raw_os_error().filter(|&c| c != 0 && c != ERROR_CANCELLED as i32).unwrap_or(ERROR_GEN_FAILURE as i32)
            },
            |_| 0,
        );
        std::process::exit(code);
    }
    match parts[..] {
        ["status"] => Ok(status()),
        ["install"] => install(),
        ["uninstall"] => uninstall(),
        _ => Err(USAGE.into()),
    }
}

pub fn install() -> Result<String, String> {
    let src = locate_source_dll()?;
    if service::is_admin() {
        install_now(&src).map_err(|e| e.to_string())?;
    } else {
        println!("Windows will now ask for administrator permission.");
        elevate(&["install"]).map_err(|e| explain(true, &e))?;
    }
    Ok("AMSI script shield installed. New PowerShell and script host sessions will be scanned in memory.".into())
}

pub fn uninstall() -> Result<String, String> {
    if service::is_admin() {
        uninstall_now().map_err(|e| e.to_string())?;
    } else {
        println!("Windows will now ask for administrator permission.");
        elevate(&["uninstall"]).map_err(|e| explain(false, &e))?;
    }
    Ok("AMSI script shield removed.".into())
}

pub fn uninstall_cleanup() -> io::Result<()> {
    let any_key = key_exists(&format!(r"SOFTWARE\Microsoft\AMSI\Providers\{CLSID}"))
        || key_exists(&format!(r"SOFTWARE\Classes\CLSID\{CLSID}"));
    let any_file = installed_dll().is_ok_and(|p| p.exists());
    if !any_key && !any_file {
        return Ok(());
    }
    uninstall_now()
}

/// Resolves the companion `holdfast_amsi.dll` beside the elevated executable itself (never accepting an arbitrary path over UAC).
fn locate_source_dll() -> Result<PathBuf, String> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let beside = dir.join(DLL_NAME);
        if beside.is_file() {
            return Ok(beside);
        }
    }
    if let Ok(inst) = installed_dll()
        && inst.is_file()
    {
        return Ok(inst);
    }
    Err(format!(
        "{DLL_NAME} was not found next to holdfast.exe. Build the workspace or place {DLL_NAME} beside holdfast.exe."
    ))
}

fn work_elevated(args: &[&str]) -> io::Result<()> {
    match args {
        ["install"] => {
            let src = locate_source_dll().map_err(io::Error::other)?;
            install_now(&src)
        }
        ["uninstall"] => uninstall_now(),
        _ => Err(io::Error::other(USAGE)),
    }
}

/// Validates that `bytes` is a PE32+ x64 Windows DLL with sections and Holdfast's COM provider exports/identity.
pub fn validate_pe64_dll(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return Err("file is not a Windows PE binary".into());
    }
    let pe_off = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    if pe_off + 26 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err("file has an invalid PE header".into());
    }
    let machine = u16::from_le_bytes(bytes[pe_off + 4..pe_off + 6].try_into().unwrap());
    let sections = u16::from_le_bytes(bytes[pe_off + 6..pe_off + 8].try_into().unwrap());
    let opt_size = u16::from_le_bytes(bytes[pe_off + 20..pe_off + 22].try_into().unwrap()) as usize;
    let chars = u16::from_le_bytes(bytes[pe_off + 22..pe_off + 24].try_into().unwrap());
    let opt_magic = u16::from_le_bytes(bytes[pe_off + 24..pe_off + 26].try_into().unwrap());
    if machine != 0x8664 || opt_magic != 0x20b || sections == 0 || opt_size < 112 || pe_off + 24 + opt_size > bytes.len() {
        return Err("AMSI provider DLL must be a valid 64-bit (PE32+) binary".into());
    }
    if chars & 0x2000 == 0 {
        return Err("AMSI provider binary is not a DLL".into());
    }
    if !bytes.windows(17).any(|w| w == b"DllGetClassObject") || !bytes.windows(22).any(|w| w == b"Holdfast AMSI Provider") {
        return Err("binary does not look like Holdfast's AMSI provider DLL".into());
    }
    Ok(())
}

fn reject_reparse(path: &Path) -> io::Result<()> {
    if let Ok(m) = fs::symlink_metadata(path)
        && (m.file_type().is_symlink() || (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0))
    {
        return Err(io::Error::other(format!("refusing redirected path {}", path.display())));
    }
    Ok(())
}

fn install_now(src: &Path) -> io::Result<()> {
    if !service::is_admin() {
        return Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
    }
    reject_reparse(src)?;
    let data = fs::read(src)?;
    validate_pe64_dll(&data).map_err(io::Error::other)?;

    let dest = installed_dll()?;
    let dest_dir = dest.parent().unwrap();
    reject_reparse(dest_dir)?;
    fs::create_dir_all(dest_dir)?;
    reject_reparse(dest_dir)?;
    reject_reparse(&dest)?;

    let had_prior = is_installed();
    let prev_dll = if dest.is_file() { fs::read(&dest).ok() } else { None };
    if !win::starts_with_ignore_case(src, &dest) {
        store::write_atomic(&dest, &data)?;
    }
    let clsid = clsid_key();
    let inproc = format!(r"{clsid}\InprocServer32");
    let provider = provider_key();
    let dest_str = dest.to_string_lossy().into_owned();
    let steps = [
        vec!["add", &clsid, "/ve", "/t", "REG_SZ", "/d", "Holdfast AMSI Provider", "/f"],
        vec!["add", &inproc, "/ve", "/t", "REG_SZ", "/d", &dest_str, "/f"],
        vec!["add", &inproc, "/v", "ThreadingModel", "/t", "REG_SZ", "/d", "Both", "/f"],
        vec!["add", &provider, "/ve", "/t", "REG_SZ", "/d", "Holdfast AMSI Provider", "/f"],
    ];
    let apply = (|| -> io::Result<()> {
        for args in steps {
            let out = win::hidden(win::system32("reg.exe")).args(args).output()?;
            if !out.status.success() {
                return Err(io::Error::other(String::from_utf8_lossy(&out.stderr).trim().to_owned()));
            }
        }
        if !is_installed() {
            return Err(io::Error::other("AMSI registration could not be verified after install"));
        }
        Ok(())
    })();
    if let Err(err) = apply {
        // Restore previous state instead of wiping a working prior installation on upgrade failure.
        if let Some(old_bytes) = prev_dll {
            let _ = store::write_atomic(&dest, &old_bytes);
        } else {
            let _ = fs::remove_file(&dest);
        }
        if !had_prior {
            for key in [&provider, &clsid] {
                let _ = win::hidden(win::system32("reg.exe")).args(["delete", key, "/f"]).output();
            }
        }
        return Err(err);
    }
    store::log_event("info", "AMSI script shield installed");
    Ok(())
}

fn uninstall_now() -> io::Result<()> {
    if !service::is_admin() {
        return Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
    }
    let mut errors = Vec::new();
    for (subkey, full) in [
        (format!(r"SOFTWARE\Microsoft\AMSI\Providers\{CLSID}"), provider_key()),
        (format!(r"SOFTWARE\Classes\CLSID\{CLSID}"), clsid_key()),
    ] {
        if !key_exists(&subkey) {
            continue;
        }
        let out = win::hidden(win::system32("reg.exe")).args(["delete", &full, "/f"]).output()?;
        if !out.status.success() && key_exists(&subkey) {
            errors.push(format!("could not delete {full}: {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
    }
    if let Ok(dest) = installed_dll()
        && dest.exists()
        && let Err(e) = fs::remove_file(&dest)
    {
        store::log_event(
            "info",
            format!("AMSI unregistered; {} is still loaded by an open process and can be deleted after restart ({e})", dest.display()),
        );
    }
    if !errors.is_empty() {
        return Err(io::Error::other(errors.join("; ")));
    }
    store::log_event("info", "AMSI script shield uninstalled");
    Ok(())
}

fn explain(install: bool, e: &io::Error) -> String {
    let what = if install { "installed" } else { "removed" };
    match e.raw_os_error().map(|c| c as u32) {
        Some(ERROR_CANCELLED) => format!("the administrator prompt was declined, so AMSI was not {what}"),
        Some(ERROR_ACCESS_DENIED) => "Windows refused administrator access".into(),
        Some(ERROR_GEN_FAILURE) => format!("AMSI could not be {what}. Holdfast's activity list has the details"),
        _ => e.to_string(),
    }
}

fn elevate(args: &[&str]) -> io::Result<()> {
    let quoted: String = args.iter().map(|a| format!("\"{a}\" ")).collect();
    let full = format!("amsi {quoted}{ELEVATED}");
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
    fn registry_keys_match_clsid_and_validates_pe64_dll() {
        assert!(clsid_key().ends_with(CLSID));
        assert!(provider_key().ends_with(CLSID));
        assert!(installed_dll().unwrap().ends_with(r"Holdfast\holdfast_amsi.dll"));
        assert!(validate_pe64_dll(b"not a pe").is_err());
        let mut fake = vec![0u8; 0x200];
        fake[0..2].copy_from_slice(b"MZ");
        fake[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        fake[0x80..0x84].copy_from_slice(b"PE\0\0");
        fake[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        fake[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections
        fake[0x80 + 20..0x80 + 22].copy_from_slice(&240u16.to_le_bytes()); // SizeOfOptionalHeader
        fake[0x80 + 22..0x80 + 24].copy_from_slice(&0x2000u16.to_le_bytes()); // IMAGE_FILE_DLL
        fake[0x80 + 24..0x80 + 26].copy_from_slice(&0x20bu16.to_le_bytes()); // PE32+
        fake.extend_from_slice(b"DllGetClassObject\0Holdfast AMSI Provider\0");
        assert!(validate_pe64_dll(&fake).is_ok());
        fake[0x80 + 22..0x80 + 24].copy_from_slice(&0x0002u16.to_le_bytes()); // EXE, not DLL
        assert!(validate_pe64_dll(&fake).is_err());
        if !service::is_admin() {
            assert_eq!(install_now(Path::new("nonexistent.dll")).unwrap_err().raw_os_error(), Some(ERROR_ACCESS_DENIED as i32));
            assert_eq!(uninstall_now().unwrap_err().raw_os_error(), Some(ERROR_ACCESS_DENIED as i32));
        }
    }
}
