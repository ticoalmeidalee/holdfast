//! What makes Holdfast an installed app for this account: a Start menu shortcut, an entry in Windows' installed
//! apps list, and a clean uninstall. `guard::turn_on` copies the program and starts it at sign-in; this does the rest.
//! Nothing needs administrator rights. The SYSTEM service has its own install and uninstall commands.
use crate::{guard, store, win};
use std::path::PathBuf;

const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Holdfast";
/// Files the installed copy owns. Everything else in the data folder is the user's: vault, quarantine, activity.
const PROGRAM_FILES: [&str; 4] = ["Holdfast.exe", "holdfast_amsi.dll", "holdfast.ico", "holdfast.png"];

fn shortcut() -> Option<PathBuf> {
    win::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_Programs).ok().map(|d| d.join("Holdfast.lnk"))
}

/// Adds the shortcut and the installed-apps entry for the copy at `exe`. A failure here leaves protection running,
/// so it is logged rather than returned.
pub fn register(exe: &std::path::Path) {
    let dir = store::data_dir();
    let icon = dir.join("holdfast.ico");
    let _ = store::write_atomic(&icon, include_bytes!("../docs/brand/holdfast.ico"));
    let quoted = format!("\"{}\"", exe.display());
    let entry = [
        ("DisplayName", "Holdfast".to_string()),
        ("DisplayVersion", env!("CARGO_PKG_VERSION").to_string()),
        ("Publisher", "Holdfast (open source)".to_string()),
        ("DisplayIcon", icon.display().to_string()),
        ("InstallLocation", dir.display().to_string()),
        ("UninstallString", format!("{quoted} uninstall")),
        ("URLInfoAbout", "https://github.com/ticoalmeidalee/holdfast".to_string()),
    ];
    let listed = entry.iter().all(|(name, value)| win::set_user_string(UNINSTALL_KEY, name, value));
    // Paths go in through the environment, so nothing in them is ever read as PowerShell.
    let linked = shortcut().is_some_and(|lnk| {
        win::hidden(win::system32(r"WindowsPowerShell\v1.0\powershell.exe"))
            .args(["-NoProfile", "-NonInteractive", "-Command", "$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:HF_LNK); $s.TargetPath=$env:HF_EXE; $s.IconLocation=$env:HF_ICO; $s.Description='Holdfast antivirus'; $s.Save()"])
            .env("HF_LNK", lnk)
            .env("HF_EXE", exe)
            .env("HF_ICO", &icon)
            .status()
            .is_ok_and(|s| s.success())
    });
    if !listed || !linked {
        store::log_event("warning", "Holdfast could not add its Start menu shortcut or installed-apps entry. Protection is not affected.");
    }
}

/// Turns protection off and removes the program, its shortcut and its entries. Keeps the user's own data.
pub fn uninstall() -> Result<String, String> {
    guard::turn_off()?;
    let mut left = Vec::new();
    if let Some(lnk) = shortcut()
        && let Err(e) = std::fs::remove_file(&lnk)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        left.push(format!("the Start menu shortcut ({e})"));
    }
    if !win::delete_user_key(UNINSTALL_KEY) {
        left.push("the entry in Settings > Apps".to_string());
    }
    win::delete_user_key(&format!(r"Software\Classes\AppUserModelId\{}", crate::notifications::APP_ID));
    // The data folder is where turn_on installed the program, so its fixed program names are Holdfast's own. A
    // HOLDFAST_DATA override is checked by data_dir and set by this same account, which gains nothing by misdirecting it.
    let dir = store::data_dir();
    let files: Vec<String> = PROGRAM_FILES.iter().map(|f| dir.join(f).display().to_string()).collect();
    // A running program cannot delete itself, so a helper removes it once this process has exited, however long a
    // message box keeps it open. Paths go in through the environment, never as PowerShell text.
    let helper = win::hidden(win::system32(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-Command", "Wait-Process -Id $env:HF_PID -ErrorAction SilentlyContinue; Remove-Item -LiteralPath ($env:HF_FILES -split '\\|') -Force -ErrorAction SilentlyContinue"])
        .env("HF_PID", std::process::id().to_string())
        .env("HF_FILES", files.join("|"))
        .spawn();
    if let Err(e) = helper {
        left.push(format!("the program files in {} ({e})", dir.display()));
    }
    if !left.is_empty() {
        return Err(format!("protection is off, but these could not be removed: {}. Delete them by hand", left.join("; ")));
    }
    let mut done = format!("Holdfast is uninstalled. Its program files are removed as soon as this window closes. Your vault, quarantine and activity are kept in {} until you delete that folder.", dir.display());
    // It runs from Program Files on its own, so removing this account's copy leaves it running.
    if crate::service::is_installed() {
        done += r#" The Holdfast system service is still installed: as administrator, run "C:\Program Files\Holdfast\holdfast.exe" uninstall-service to remove it."#;
    }
    Ok(done)
}
