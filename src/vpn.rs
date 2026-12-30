//! Runs one WireGuard tunnel through the official WireGuard for Windows program, which brings its own signed driver.
//! It turns a configuration file into a Windows service: https://github.com/WireGuard/wireguard-windows/blob/master/docs/enterprise.md
use crate::{service, store, win};
use std::ffi::{c_void, OsStr};
use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::Duration;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::Cryptography::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, READ_CONTROL, WRITE_DAC,
};
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::*;

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> HANDLE;
    fn OpenProcessToken(process: HANDLE, access: u32, token: *mut HANDLE) -> i32;
}

const TOKEN_QUERY: u32 = 0x0008;

/// WireGuard names the tunnel after its file, `holdfast.conf.dpapi`.
const NAME: &str = "holdfast";
const SERVICE: &str = "WireGuardTunnel$holdfast";
const ELEVATED: &str = "--elevated";
const USAGE: &str = "use holdfast vpn import <file>, connect, disconnect or status";

/// Windows keeps this bit free for applications. It marks results that Holdfast worked out itself, so that an error from
/// Windows with the same number cannot pass for one of them, not even as the exit code of the elevated copy.
const OWN: u32 = 1 << 29;
const STOPPED_EARLY: u32 = OWN | ERROR_PROCESS_ABORTED;
const TOO_SLOW: u32 = OWN | ERROR_SERVICE_REQUEST_TIMEOUT;
const NOT_REMOVED: u32 = OWN | ERROR_SERVICE_EXISTS;
const NO_ANSWER: u32 = OWN | WAIT_TIMEOUT;
const ANSWER_UNKNOWN: u32 = OWN | ERROR_READ_FAULT;
const NOT_CONFIRMED: u32 = OWN | ERROR_SERVICE_NOT_ACTIVE;

/// Functional health of the VPN tunnel, distinguishing running service state from confirmed server reachability.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VpnHealth {
    /// Tunnel service is running and WireGuard confirmed a server handshake.
    Active,
    /// Tunnel service is running, but a non-admin session cannot query WireGuard handshakes.
    RunningUnverified,
    /// Tunnel service is running, but the server has not answered yet.
    NoHandshake,
    /// Tunnel service is running, but WireGuard could not report handshake status.
    HandshakeError,
    /// Tunnel service stopped with an error.
    StoppedWithError,
    /// Tunnel service is turning on or off.
    Transitioning,
    /// WireGuard client is installed and a config is imported, but the tunnel is off.
    Configured,
    /// WireGuard client is installed, but no configuration has been imported.
    NotConfigured,
    /// WireGuard for Windows is not installed.
    ClientMissing,
    /// Tunnel state or paths could not be queried.
    #[default]
    Unavailable,
}

/// Snapshot of VPN state for the desktop UI.
#[derive(Clone, Debug, Default)]
pub struct VpnView {
    pub client_installed: bool,
    pub imported: bool,
    pub running: bool,
    pub health: VpnHealth,
    pub summary: String,
}

pub fn view() -> VpnView {
    let client_result = client_dir().and_then(|d| find_client(&d));
    let imported = config_path().map(|p| is_imported(&p));
    let state = tunnel_state().map_err(|e| explain(&e));
    classify_view(state, service::is_admin(), handshake, client_result, imported, store::now())
}

fn classify_view(
    state: Result<Option<u32>, String>,
    is_admin: bool,
    handshake_result: impl FnOnce() -> io::Result<Option<u64>>,
    client_result: Result<(), String>,
    imported: Result<bool, String>,
    now: u64,
) -> VpnView {
    let client_installed = client_result.is_ok();
    let imported_ok = imported.as_ref().copied().unwrap_or(false);
    let state = match state {
        Ok(s) => s,
        Err(e) => {
            return VpnView {
                client_installed,
                imported: imported_ok,
                running: false,
                health: VpnHealth::Unavailable,
                summary: format!("VPN status unavailable: {e}"),
            };
        }
    };
    if state == Some(SERVICE_RUNNING) {
        let (health, server) = if !is_admin {
            (
                VpnHealth::RunningUnverified,
                "Run as administrator to confirm whether the server answers.".into(),
            )
        } else {
            match handshake_result() {
                Ok(Some(time)) => (
                    VpnHealth::Active,
                    format!("The server last answered {} seconds ago.", now.saturating_sub(time)),
                ),
                Ok(None) => (VpnHealth::NoHandshake, "The server has not answered yet.".into()),
                Err(e) => (
                    VpnHealth::HandshakeError,
                    format!("WireGuard could not say whether the server answers: {e}"),
                ),
            }
        };
        return VpnView {
            client_installed,
            imported: imported_ok,
            running: true,
            health,
            summary: format!("The VPN is on. {server}"),
        };
    }
    if let Err(e) = client_result {
        return VpnView {
            client_installed: false,
            imported: imported_ok,
            running: false,
            health: VpnHealth::ClientMissing,
            summary: format!("The VPN is off: {e}."),
        };
    }
    let (health, summary) = match state {
        Some(SERVICE_STOPPED) => (
            VpnHealth::StoppedWithError,
            "The VPN is off, because WireGuard stopped with an error. Run holdfast vpn connect to try again.".into(),
        ),
        Some(_) => (VpnHealth::Transitioning, "The VPN is turning on or off.".into()),
        None => match imported {
            Ok(true) => (VpnHealth::Configured, "The VPN is off. Run holdfast vpn connect to turn it on.".into()),
            Ok(false) => (
                VpnHealth::NotConfigured,
                "The VPN is not set up. Run holdfast vpn import <file> with a WireGuard configuration file.".into(),
            ),
            Err(e) => (VpnHealth::Unavailable, format!("VPN status unavailable: {e}")),
        },
    };
    VpnView { client_installed: true, imported: imported_ok, running: false, health, summary }
}

pub fn import_file(path: &Path) -> Result<String, String> {
    command(&["import".into(), path.to_string_lossy().into_owned()])
}

pub fn connect_now() -> Result<String, String> {
    command(&["connect".into()])
}

pub fn disconnect_now() -> Result<String, String> {
    command(&["disconnect".into()])
}

/// Returns what to tell the user. Asks for administrator rights when a change needs them.
pub fn command(args: &[String]) -> Result<String, String> {
    let mut args: Vec<&str> = args.iter().map(String::as_str).collect();
    // The elevated copy has no terminal, so its exit code carries the Windows error back.
    if args.last() == Some(&ELEVATED) {
        args.pop();
        let code = work(&args).map_or_else(
            |e| {
                store::log_event("warning", format!("VPN {} failed: {}", args.first().unwrap_or(&""), plain(&e)));
                exit_code(&e)
            },
            |_| 0,
        );
        std::process::exit(code);
    }
    match args[..] {
        ["status"] => status(),
        ["import", file] => {
            // Checked here too, because only this copy can explain what is wrong.
            let blocks_leaks = read_config(Path::new(file))?.1;
            let file = std::path::absolute(file).map_err(|e| e.to_string())?;
            change(&["import", &file.to_string_lossy()]).map_err(|e| explain(&e))?;
            Ok(format!(
                "The VPN is set up. {} The original file still holds your private key, so delete it or keep it safe. \
                 Run holdfast vpn connect to turn the VPN on. If it is already on, disconnect first to use the new settings.",
                if blocks_leaks {
                    "All internet traffic will go through it, and is blocked while the VPN server cannot be reached."
                } else {
                    "Its settings do not block traffic outside the VPN, so some traffic may bypass it."
                }
            ))
        }
        ["connect"] => {
            find_client(&client_dir()?)?;
            if !is_imported(&config_path()?) {
                return Err("no VPN is set up yet. Run holdfast vpn import <file> with a WireGuard configuration file".into());
            }
            if tunnel_state().map_err(|e| explain(&e))? == Some(SERVICE_RUNNING) {
                return Ok("The VPN is already on.".into());
            }
            connected(change(&args))
        }
        ["disconnect"] => {
            if tunnel_state().map_err(|e| explain(&e))?.is_none() {
                return Ok("The VPN is already off.".into());
            }
            find_client(&client_dir()?)?;
            change(&args).map_err(|e| explain(&e))?;
            Ok("The VPN is off.".into())
        }
        _ => Err(USAGE.into()),
    }
}

fn connected(result: io::Result<()>) -> Result<String, String> {
    match result {
        Ok(()) => Ok("The VPN is on, and the server answered. It comes back after a restart until you disconnect.".into()),
        Err(e) if is_error(&e, NO_ANSWER) => Ok("The VPN is on, but the server has not answered yet. \
            If the internet does not work, run holdfast vpn disconnect and check the configuration."
            .into()),
        Err(e) if is_error(&e, ANSWER_UNKNOWN) => Ok("The VPN is on, but WireGuard could not say whether the server answers. \
            Holdfast's activity list has the details."
            .into()),
        Err(e) => Err(explain(&e)),
    }
}

fn change(args: &[&str]) -> io::Result<()> {
    if service::is_admin() {
        return work(args);
    }
    println!("Windows will now ask for administrator permission.");
    elevate(&elevated_args(args))
}

/// The part that needs administrator rights.
fn work(args: &[&str]) -> io::Result<()> {
    let log = |text| store::log_event("warning", text);
    match args {
        ["import", file] => {
            let text = read_config(Path::new(file)).map_err(io::Error::other)?.0;
            save_config(&config_path().map_err(io::Error::other)?, &text)?;
            protect_stored();
            Ok(())
        }
        ["connect"] => {
            connect(&config_path().map_err(io::Error::other)?, run_wireguard, tunnel_state, pause, log)?;
            wait_for_server(handshake, run_wireguard, tunnel_state, pause, log)
        }
        ["disconnect"] => {
            turn_off(run_wireguard, tunnel_state, pause)?;
            protect_stored();
            Ok(())
        }
        _ => Err(io::Error::other(USAGE)),
    }
}

fn pause() {
    std::thread::sleep(Duration::from_millis(100));
}

/// Turns the VPN off and deletes the stored configuration. Needs administrator rights.
/// A failed first step does not stop the second, and the error names everything that is left.
pub fn uninstall_cleanup() -> io::Result<()> {
    remove_all(&config_path().map_err(io::Error::other)?, run_wireguard, tunnel_state, pause)
}

fn remove_all(
    config: &Path,
    run: impl Fn(&[&OsStr]) -> io::Result<()>,
    state: impl Fn() -> io::Result<Option<u32>>,
    pause: impl Fn(),
) -> io::Result<()> {
    let dir = config.parent().unwrap();
    let mut left = Vec::new();
    if let Err(e) = turn_off(run, state, pause) {
        left.push(format!("the VPN could not be turned off: {}", plain(&e)));
    }
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            left.push(format!("{} with the VPN's private key could not be deleted: {e}", dir.display()));
        }
        _ => {}
    }
    if left.is_empty() { Ok(()) } else { Err(io::Error::other(left.join("; "))) }
}

const NOT_SAVED: &str = "the configuration was not saved. Delete that folder as administrator and import again";
const NOT_TURNED_ON: &str = "the VPN was not turned on. Delete that folder as administrator and import the configuration again";
const NOT_ENCRYPTED: &str = "the configuration was not encrypted. Delete that folder as administrator and import again";

fn save_config(path: &Path, text: &str) -> io::Result<()> {
    let dir = path.parent().unwrap();
    let parent = dir.parent().unwrap();
    std::fs::create_dir_all(parent)?;
    // Whoever owns the parent folder could swap the one inside it between the steps below.
    check_owner(parent, NOT_SAVED)?;
    std::fs::create_dir_all(dir)?;
    // Before the file exists, so the private key is never readable by other users.
    lock_folder(dir)?;
    // After locking, when nobody else can take the folder over any more.
    check_owner(dir, NOT_SAVED)?;
    write_config(path, text)
}

fn write_config(path: &Path, text: &str) -> io::Result<()> {
    store::write_atomic(path, &protect(text.as_bytes())?)
}

/// Where older versions kept the configuration in plain text: the same name without `.dpapi`.
fn unprotected(config: &Path) -> PathBuf {
    config.with_extension("")
}

/// Makes sure that the stored configuration is encrypted and intact, before WireGuard gets to see it.
fn ready(config: &Path) -> io::Result<()> {
    let old = unprotected(config);
    let has_old = old.try_exists()?;
    if has_old && !config.try_exists()? {
        write_config(config, &read_config(&old).map_err(io::Error::other)?.0)?;
    }
    let text = String::from_utf8(unprotect(&std::fs::read(config)?)?);
    if !text.is_ok_and(|t| check_config(&t).is_ok()) {
        return Err(io::Error::other("the stored VPN configuration is damaged, so it was not used. Import it again"));
    }
    // Last, when the encrypted copy is known to work.
    if has_old { std::fs::remove_file(old) } else { Ok(()) }
}

/// Encrypts a configuration that an older version stored in plain text. Needs administrator rights.
/// While a tunnel is installed the file stays, because Windows starts the tunnel from it.
pub fn protect_stored() {
    let result = config_path()
        .map_err(io::Error::other)
        .and_then(|config| protect_stored_checked(&config, tunnel_state, ensure_config_locked));
    if let Err(e) = result {
        store::log_event("warning", format!("The VPN's private key is still stored without encryption: {}", plain(&e)));
    }
}

fn protect_stored_checked(
    config: &Path,
    state: impl Fn() -> io::Result<Option<u32>>,
    ensure_acl: impl Fn(&Path, &str) -> io::Result<()>,
) -> io::Result<()> {
    if !unprotected(config).try_exists()? || state()?.is_some() {
        return Ok(());
    }
    ensure_acl(config, NOT_ENCRYPTED)?;
    ready(config)
}

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr().cast_mut() }
}

/// Copies what Windows returned and frees it.
/// SAFETY: `out` must come from a DPAPI call that succeeded.
unsafe fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    unsafe {
        let data = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData.cast());
        data
    }
}

/// The format of WireGuard's own `.conf.dpapi` files, which carry the tunnel's name as description.
/// For this PC rather than this user, because the tunnel reads it as SYSTEM. The folder keeps other users out.
fn protect(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = CRYPT_INTEGER_BLOB::default();
    let flags = CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE;
    // SAFETY: the input and the name outlive the call, and Windows allocates the output.
    unsafe {
        if CryptProtectData(&blob(data), win::wide(NAME).as_ptr(), null(), null(), null(), flags, &mut out) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(take(out))
    }
}

fn unprotect(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = CRYPT_INTEGER_BLOB::default();
    // SAFETY: the input outlives the call, and Windows allocates the output.
    unsafe {
        if CryptUnprotectData(&blob(data), null_mut(), null(), null(), null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out) == 0 {
            let e = io::Error::last_os_error();
            return Err(io::Error::other(format!(
                "the stored VPN configuration is damaged or was made on another PC, so it was not used. Import it again ({e})"
            )));
        }
        Ok(take(out))
    }
}

/// WireGuard runs the configuration as SYSTEM, so its folder and files must belong to a trusted owner
/// and keep the restrictive SYSTEM + Administrators DACL required by machine-scoped DPAPI.
fn connect(
    config: &Path,
    run: impl Fn(&[&OsStr]) -> io::Result<()>,
    state: impl Fn() -> io::Result<Option<u32>>,
    pause: impl Fn(),
    log: impl Fn(String),
) -> io::Result<()> {
    connect_checked(config, ensure_config_locked, run, state, pause, log)
}

fn connect_checked(
    config: &Path,
    ensure_acl: impl Fn(&Path, &str) -> io::Result<()>,
    run: impl Fn(&[&OsStr]) -> io::Result<()>,
    state: impl Fn() -> io::Result<Option<u32>>,
    pause: impl Fn(),
    log: impl Fn(String),
) -> io::Result<()> {
    ensure_acl(config, NOT_TURNED_ON)?;
    // A tunnel that is already starting has read its file.
    if matches!(state()?, None | Some(SERVICE_STOPPED)) {
        ready(config)?;
    }
    turn_on(config, run, state, pause, log)
}

fn turn_on(
    config: &Path,
    run: impl Fn(&[&OsStr]) -> io::Result<()>,
    state: impl Fn() -> io::Result<Option<u32>>,
    pause: impl Fn(),
    log: impl Fn(String),
) -> io::Result<()> {
    // One that Windows is already starting only needs waiting for. WireGuard replaces a stopped one itself.
    if matches!(state()?, None | Some(SERVICE_STOPPED))
        && let Err(e) = run(&["/installtunnelservice".as_ref(), config.as_ref()])
    {
        return Err(clean_up(e, run, state, pause, log));
    }
    let result = (|| {
        for _ in 0..300 {
            match state()? {
                Some(SERVICE_RUNNING) => return Ok(()),
                None | Some(SERVICE_STOPPED) => return Err(os_error(STOPPED_EARLY)),
                _ => pause(),
            }
        }
        Err(os_error(TOO_SLOW))
    })();
    result.map_err(|e| clean_up(e, run, state, pause, log))
}

/// Removes a tunnel that failed: left installed, it would try again at every start of Windows.
/// Returns the cause only when the tunnel is really gone.
fn clean_up(
    cause: io::Error,
    run: impl Fn(&[&OsStr]) -> io::Result<()>,
    state: impl Fn() -> io::Result<Option<u32>>,
    pause: impl Fn(),
    log: impl Fn(String),
) -> io::Error {
    if matches!(state(), Ok(None)) {
        return cause;
    }
    let removed = run(&["/uninstalltunnelservice".as_ref(), NAME.as_ref()]);
    // WireGuard returns before the tunnel has closed. After a failed removal there is nothing to wait for.
    for _ in 0..if removed.is_ok() { 300 } else { 1 } {
        if matches!(state(), Ok(None)) {
            return cause;
        }
        pause();
    }
    let why = removed.map_or_else(|e| e.to_string(), |()| "Windows still lists it".into());
    // Logged here, because only an error code gets back from the elevated copy.
    log(format!("The VPN failed ({}), and its tunnel could not be removed: {why}", plain(&cause)));
    os_error(NOT_REMOVED)
}

/// WireGuard reports a running tunnel even when the server is wrong or down.
fn wait_for_server(
    handshake: impl Fn() -> io::Result<Option<u64>>,
    run: impl Fn(&[&OsStr]) -> io::Result<()>,
    state: impl Fn() -> io::Result<Option<u32>>,
    pause: impl Fn(),
    log: impl Fn(String),
) -> io::Result<()> {
    let mut seen = (Ok(None), Ok(None));
    for _ in 0..100 {
        // The service second: an answer from a tunnel that has closed since does not mean that the VPN is on.
        seen = (handshake(), state());
        match seen {
            (Ok(Some(_)), Ok(Some(SERVICE_RUNNING))) => return Ok(()),
            (_, Ok(None | Some(SERVICE_STOPPED))) => {
                return Err(clean_up(os_error(STOPPED_EARLY), run, state, pause, log));
            }
            _ => pause(),
        }
    }
    // With the service running the VPN is on, so a failed look at the server must not count as a failed connection.
    Err(os_error(match seen {
        (Ok(_), Ok(Some(SERVICE_RUNNING))) => NO_ANSWER,
        (Err(e), Ok(Some(SERVICE_RUNNING))) => {
            log(format!("WireGuard could not say whether the VPN server answers: {e}"));
            ANSWER_UNKNOWN
        }
        (_, service) => {
            let why = service.map_or_else(|e| e.to_string(), |s| format!("its service is in state {}", s.unwrap_or(0)));
            log(format!("Holdfast could not confirm that the VPN is on: {why}"));
            NOT_CONFIRMED
        }
    }))
}

fn turn_off(
    run: impl Fn(&[&OsStr]) -> io::Result<()>,
    state: impl Fn() -> io::Result<Option<u32>>,
    pause: impl Fn(),
) -> io::Result<()> {
    if state()?.is_none() {
        return Ok(());
    }
    run(&["/uninstalltunnelservice".as_ref(), NAME.as_ref()])?;
    // WireGuard returns before the tunnel has closed. One that only stopped would come back at the next start of Windows.
    for _ in 0..300 {
        if state()?.is_none() {
            return Ok(());
        }
        pause();
    }
    Err(os_error(TOO_SLOW))
}

fn status() -> Result<String, String> {
    let state = tunnel_state().map_err(|e| explain(&e))?;
    if state == Some(SERVICE_RUNNING) {
        let server = if !service::is_admin() {
            "Run this as administrator to see whether the server answers.".into()
        } else {
            match handshake() {
                Ok(Some(time)) => format!("The server last answered {} seconds ago.", store::now().saturating_sub(time)),
                Ok(None) => "The server has not answered yet.".into(),
                Err(e) => format!("WireGuard could not say whether the server answers: {e}"),
            }
        };
        return Ok(format!("The VPN is on. {server}"));
    }
    if let Err(e) = find_client(&client_dir()?) {
        return Ok(format!("The VPN is off: {e}."));
    }
    Ok(match state {
        Some(SERVICE_STOPPED) => "The VPN is off, because WireGuard stopped with an error. Run holdfast vpn connect to try again.",
        Some(_) => "The VPN is turning on or off.",
        None if is_imported(&config_path()?) => "The VPN is off. Run holdfast vpn connect to turn it on.",
        None => "The VPN is not set up. Run holdfast vpn import <file> with a WireGuard configuration file.",
    }
    .into())
}

fn explain(e: &io::Error) -> String {
    match e.raw_os_error().map(|c| c as u32) {
        Some(ERROR_CANCELLED) => "the administrator prompt was declined, so nothing changed".into(),
        Some(ERROR_ACCESS_DENIED) => "Windows refused administrator access".into(),
        Some(STOPPED_EARLY) => "WireGuard could not keep the VPN running, so it was turned off again. Often the server's name \
            cannot be found, or another VPN is in the way. As administrator, wireguard /dumplog shows the reason"
            .into(),
        Some(NOT_REMOVED) => "the VPN failed, and Holdfast could not confirm that it is off. It may try again at every \
            start of Windows. Run holdfast vpn disconnect. Holdfast's activity list has the details"
            .into(),
        Some(NOT_CONFIRMED) => "Holdfast could not confirm that the VPN is running, so do not rely on it. Check holdfast vpn \
            status, or run holdfast vpn disconnect. Holdfast's activity list has the details"
            .into(),
        Some(TOO_SLOW) => "WireGuard took too long. Check holdfast vpn status".into(),
        Some(ERROR_GEN_FAILURE) => "the administrator step failed. Holdfast's activity list has the details".into(),
        _ => e.to_string(),
    }
}

/// Fixed folders that only administrators can write to, so malware cannot swap the program or the settings.
fn client_dir() -> Result<PathBuf, String> {
    Ok(win::known_folder(&FOLDERID_ProgramFiles).map_err(|e| e.to_string())?.join("WireGuard"))
}

fn config_path() -> Result<PathBuf, String> {
    let programs = win::known_folder(&FOLDERID_ProgramFiles).map_err(|e| e.to_string())?;
    Ok(programs.join("Holdfast").join("vpn").join(format!("{NAME}.conf.dpapi")))
}

fn find_client(dir: &Path) -> Result<(), String> {
    if ["wireguard.exe", "wg.exe"].iter().all(|exe| dir.join(exe).is_file()) {
        return Ok(());
    }
    Err("WireGuard for Windows is not installed. Get it from https://www.wireguard.com/install/ or run \
         winget install WireGuard.WireGuard"
        .into())
}

/// A normal user may not look inside the folder. Windows then answers "access denied" only for a file that exists.
fn is_imported(config: &Path) -> bool {
    let exists = |p: &Path| p.try_exists().unwrap_or_else(|e| e.kind() == io::ErrorKind::PermissionDenied);
    exists(config) || exists(&unprotected(config))
}

fn run_client(exe: &str, args: &[&OsStr]) -> io::Result<String> {
    let dir = client_dir().map_err(io::Error::other)?;
    find_client(&dir).map_err(io::Error::other)?;
    run(&dir.join(exe), args)
}

fn run_wireguard(args: &[&OsStr]) -> io::Result<()> {
    run_client("wireguard.exe", args).map(|_| ())
}

fn run(exe: &Path, args: &[&OsStr]) -> io::Result<String> {
    let out = win::hidden(exe).args(args).output()?;
    if !out.status.success() {
        return Err(io::Error::other(safe_text(&String::from_utf8_lossy(&out.stderr))));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into())
}

/// Another program's error, made fit for logs: one short line without anything that could be a key.
fn safe_text(text: &str) -> String {
    // First, because a character that is dropped later could split a key and hide it from the check below.
    let text: String = text.chars().filter(|c| c.is_whitespace() || !c.is_control()).collect();
    let in_key = |c: char| c.is_ascii_alphanumeric() || "+/=".contains(c);
    let mut safe = String::new();
    for part in text.split_whitespace().collect::<Vec<_>>().join(" ").split_inclusive(|c| !in_key(c)) {
        let word = part.trim_end_matches(|c| !in_key(c));
        // A key has 44 characters. Shorter pieces count too, because WireGuard quotes broken keys.
        // Half a key has 22. Real words get that long too, but unlike a key they have no capitals after the first letter.
        let mixed = word.bytes().any(|b| b.is_ascii_lowercase()) && word.bytes().skip(1).any(|b| b.is_ascii_uppercase());
        safe += if word.len() >= 24 || word.len() >= 22 && mixed { "[redacted]" } else { word };
        safe += &part[word.len()..];
    }
    safe.chars().take(300).collect()
}

/// When the server last answered, in Unix time. Needs administrator rights.
fn handshake() -> io::Result<Option<u64>> {
    // Never `dump` or `showconf`: they print the private key.
    let args = ["show", NAME, "latest-handshakes"].map(OsStr::new);
    run_client("wg.exe", &args).map(|out| newest_handshake(&out))
}

/// One line per peer: its public key, a tab and the time, or 0 for never.
fn newest_handshake(out: &str) -> Option<u64> {
    out.lines().filter_map(|l| l.split('\t').nth(1)?.trim().parse().ok()).filter(|&t| t > 0).max()
}

// Declared here because windows-sys has them behind a feature that nothing else in Holdfast needs.
#[link(name = "advapi32")]
unsafe extern "system" {
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        text: *const u16,
        revision: u32,
        descriptor: *mut PSECURITY_DESCRIPTOR,
        size: *mut u32,
    ) -> i32;
    fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
        descriptor: PSECURITY_DESCRIPTOR,
        revision: u32,
        parts: u32,
        text: *mut *mut u16,
        len: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: PSID, text: *mut *mut u16) -> i32;
    fn GetTokenInformation(token: HANDLE, class: TOKEN_INFORMATION_CLASS, info: *mut c_void, len: u32, returned: *mut u32) -> i32;
    fn GetNamedSecurityInfoW(
        name: *const u16,
        kind: i32,
        parts: u32,
        owner: *mut PSID,
        group: *mut PSID,
        dacl: *mut *mut ACL,
        sacl: *mut *mut ACL,
        descriptor: *mut PSECURITY_DESCRIPTOR,
    ) -> u32;
    fn SetNamedSecurityInfoW(
        name: *const u16,
        kind: i32,
        parts: u32,
        owner: PSID,
        group: PSID,
        dacl: *const ACL,
        sacl: *const ACL,
    ) -> u32;
}
const SDDL_REVISION_1: u32 = 1;
const SE_FILE_OBJECT: i32 = 1;

/// Full control for SYSTEM and Administrators, passed on to files inside. `P` keeps out what the parent folder allows.
const LOCKED: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// Full control for SYSTEM and Administrators on an individual stored config file.
const LOCKED_FILE: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// Applies a protected DACL SDDL string to `path` via `SetNamedSecurityInfoW`.
fn apply_protected_dacl(path: &Path, sddl: &str) -> io::Result<()> {
    let (mut descriptor, mut dacl, mut present, mut defaulted) = (null_mut(), null_mut(), 0, 0);
    // SAFETY: the strings outlive the calls, and the list is used before the descriptor that holds it is freed.
    let code = unsafe {
        let text = win::wide(sddl);
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut descriptor, null_mut()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let ok = GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted);
        // Setting a missing list would let everyone in.
        let code = if ok == 0 || dacl.is_null() {
            ERROR_INVALID_ACL
        } else {
            // Replaces the whole list, unlike icacls /grant:r, which keeps what others were granted.
            let parts = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
            SetNamedSecurityInfoW(win::wide(path).as_ptr(), SE_FILE_OBJECT, parts, null_mut(), null_mut(), dacl, null())
        };
        LocalFree(descriptor);
        code
    };
    if code != 0 { Err(os_error(code)) } else { Ok(()) }
}

/// Only Windows itself and administrators may open the folder, now and for files added later.
fn lock_folder(dir: &Path) -> io::Result<()> {
    apply_protected_dacl(dir, LOCKED)?;
    // A drive without permissions, such as FAT, can accept them and keep nothing.
    if is_locked(&security(dir, DACL_SECURITY_INFORMATION)?) {
        return Ok(());
    }
    Err(io::Error::other("the VPN folder could not be closed to other users, so the configuration was not saved"))
}

fn lock_file(file: &Path) -> io::Result<()> {
    apply_protected_dacl(file, LOCKED_FILE)?;
    if is_file_locked(&security(file, DACL_SECURITY_INFORMATION)?) {
        return Ok(());
    }
    Err(io::Error::other("the VPN configuration file could not be closed to other users"))
}

/// Verifies trusted folder ownership and verifies or restores the restrictive SYSTEM + Administrators DACL
/// on the VPN folder and any stored config files before machine-scoped DPAPI migration or tunnel use.
fn ensure_config_locked(config: &Path, outcome: &str) -> io::Result<()> {
    let dir = config.parent().unwrap();
    check_owner(dir, outcome)?;
    if !is_locked(&security(dir, DACL_SECURITY_INFORMATION)?) {
        lock_folder(dir)?;
        // Re-check owner after locking, closing any window before the ACL was tightened.
        check_owner(dir, outcome)?;
    }
    let old = unprotected(config);
    for file in [config, old.as_path()] {
        match security(file, DACL_SECURITY_INFORMATION) {
            Ok(dacl) => {
                check_owner(file, outcome)?;
                if !is_file_locked(&dacl) {
                    lock_file(file)?;
                    check_owner(file, outcome)?;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Leaves an open file or folder to Windows, administrators and the current user, whatever its parent folder allows.
/// The handle needs WRITE_DAC and FILE_READ_ATTRIBUTES.
pub fn make_private(file: &File) -> io::Result<()> {
    let user = current_user_owner();
    let user = user.strip_prefix("O:").ok_or_else(|| io::Error::other("Windows did not say who the current user is"))?;
    let inherit = if file.metadata()?.is_dir() { "OICI" } else { "" };
    let list: String = ["SY", "BA", user].map(|who| format!("(A;{inherit};FA;;;{who})")).concat();
    let text = win::wide(format!("D:P{list}"));
    let mut descriptor = null_mut();
    // SAFETY: the text and the handle outlive the calls, and the descriptor is freed after its last use.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut descriptor, null_mut()) == 0 {
            return Err(io::Error::last_os_error());
        }
        let ok = SetKernelObjectSecurity(file.as_raw_handle(), DACL_SECURITY_INFORMATION, descriptor);
        let error = io::Error::last_os_error();
        LocalFree(descriptor);
        if ok == 0 { Err(error) } else { Ok(()) }
    }
}

/// Opens a folder itself, never what a link leads to, to look at or change its permissions.
pub fn open_folder(dir: &Path, access: u32) -> io::Result<File> {
    let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
    File::options().access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL | access).custom_flags(flags).open(dir)
}

pub fn make_folder_private(dir: &Path) -> io::Result<()> {
    make_private(&open_folder(dir, WRITE_DAC)?)
}

/// Windows may add flags of its own between `D:P` and the list.
fn is_locked(permissions: &str) -> bool {
    permissions.starts_with("D:P") && permissions.split_once('(').map(|p| p.1) == LOCKED.split_once('(').map(|p| p.1)
}

/// Accepts either an inherited-only SYSTEM + Administrators DACL from the locked folder or an explicit protected one.
fn is_file_locked(permissions: &str) -> bool {
    let Some((_, aces)) = permissions.split_once('(') else { return false };
    (permissions.starts_with("D:P") && aces == "A;;FA;;;SY)(A;;FA;;;BA)")
        || (permissions.starts_with("D:") && aces == "A;ID;FA;;;SY)(A;ID;FA;;;BA)")
}

/// An owner can always change the permissions back, so a folder that someone else made first is not safe for the key.
/// `outcome` tells the user what did not happen and what to do.
fn check_owner(dir: &Path, outcome: &str) -> io::Result<()> {
    let owner = security(dir, OWNER_SECURITY_INFORMATION)?;
    if is_trusted_owner(&owner) {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "{} does not belong to Windows, the administrators, or the current user ({owner}), so {outcome}",
        dir.display()
    )))
}

/// SYSTEM, Administrators, or the current user. Windows shortens well-known SIDs to two letters.
fn is_trusted_owner(owner: &str) -> bool {
    matches!(owner.strip_prefix("O:"), Some("SY" | "S-1-5-18" | "BA" | "S-1-5-32-544")) || owner == current_user_owner()
}

/// The current user's owner SID in SDDL format. Fails closed: if we cannot read it, it is not trusted.
fn current_user_owner() -> String {
    // SAFETY: the token handle is checked, used, and closed here; the buffer is allocated by us.
    unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return String::new();
        }
        let mut len = 0u32;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut len);
        let mut buf = vec![0u8; len as usize];
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len);
        CloseHandle(token);
        if ok == 0 || len == 0 {
            return String::new();
        }
        // TOKEN_USER: a SID pointer at the start.
        let sid = *(buf.as_ptr().cast::<*mut c_void>());
        if sid.is_null() {
            return String::new();
        }
        let mut text = null_mut();
        if ConvertSidToStringSidW(sid, &mut text) == 0 {
            return String::new();
        }
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(text, wcslen(text) as usize));
        LocalFree(text.cast());
        if result.is_empty() {
            return String::new();
        }
        format!("O:{result}")
    }
}

/// Length of a null-terminated wide string.
unsafe fn wcslen(s: *const u16) -> usize {
    let mut n = 0;
    unsafe {
        while *s.add(n) != 0 {
            n += 1;
        }
    }
    n
}

/// The folder's owner or permissions, whichever `part` asks for, in the notation of `LOCKED`.
pub fn security(dir: &Path, part: OBJECT_SECURITY_INFORMATION) -> io::Result<String> {
    let (mut descriptor, mut text, mut len) = (null_mut(), null_mut(), 0);
    // SAFETY: Windows allocates both results; the text has `len` characters, and both are freed after their last use.
    unsafe {
        let name = win::wide(dir);
        let code =
            GetNamedSecurityInfoW(name.as_ptr(), SE_FILE_OBJECT, part, null_mut(), null_mut(), null_mut(), null_mut(), &mut descriptor);
        if code != 0 {
            return Err(os_error(code));
        }
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, SDDL_REVISION_1, part, &mut text, &mut len);
        let error = io::Error::last_os_error();
        LocalFree(descriptor);
        if ok == 0 {
            return Err(error);
        }
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(text, len as usize));
        LocalFree(text.cast());
        Ok(result.trim_end_matches('\0').into())
    }
}

fn read_config(file: &Path) -> Result<(String, bool), String> {
    let data = std::fs::read(file).map_err(|e| format!("{} could not be read: {e}", file.display()))?;
    let text = String::from_utf8(data).map_err(|_| "the configuration is not a UTF-8 text file")?;
    let text = text.trim_start_matches('\u{feff}').to_string();
    let blocks_leaks = check_config(&text)?;
    Ok((text, blocks_leaks))
}

/// Checks what WireGuard for Windows would refuse later, when it can no longer explain why. Returns whether its
/// kill switch will be on. Errors never quote the file, because a misplaced private key could be in any part of it.
fn check_config(text: &str) -> Result<bool, String> {
    #[derive(Default)]
    struct Peer {
        key: bool,
        ips: bool,
        everything: bool,
        endpoint: bool,
    }
    let (mut section, mut private_key, mut address, mut table_off) = ("", false, false, false);
    let mut peers: Vec<Peer> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap().trim();
        let bad = |why: &str| Err(format!("line {} of the configuration {why}", i + 1));
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case("[interface]") {
            section = "interface";
            continue;
        }
        if line.eq_ignore_ascii_case("[peer]") {
            section = "peer";
            peers.push(Peer::default());
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return bad("is not a WireGuard setting");
        };
        let (key, value) = (key.trim().to_ascii_lowercase(), value.trim());
        let list = || value.split(',').map(str::trim);
        let ok = match (section, key.as_str()) {
            ("interface", "privatekey") => {
                private_key = true;
                is_key(value)
            }
            ("interface", "address") => {
                address = true;
                list().all(|a| prefix(a).is_some())
            }
            ("interface", "dns") => list().all(|d| !d.is_empty()),
            ("interface", "listenport") => value.parse::<u16>().is_ok(),
            ("interface", "mtu") => value.parse::<u16>().is_ok_and(|m| m >= 576),
            ("interface", "table") => {
                table_off = value == "off";
                ["off", "auto", "main"].contains(&value) || value.parse::<u32>().is_ok()
            }
            ("interface", "preup" | "postup" | "predown" | "postdown") => {
                return bad("runs a command with full control of the PC. Remove it to import the file");
            }
            ("peer", _) => {
                let peer = peers.last_mut().unwrap();
                match key.as_str() {
                    "publickey" => {
                        peer.key = true;
                        is_key(value)
                    }
                    "presharedkey" => is_key(value),
                    "allowedips" => {
                        peer.ips = true;
                        peer.everything |= list().any(|a| prefix(a) == Some(0));
                        list().all(|a| prefix(a).is_some())
                    }
                    "endpoint" => {
                        peer.endpoint = true;
                        is_endpoint(value)
                    }
                    "persistentkeepalive" => value == "off" || value.parse::<u16>().is_ok(),
                    _ => return bad("is not a WireGuard setting"),
                }
            }
            _ => return bad("is not a WireGuard setting"),
        };
        if !ok {
            return bad("has a value that WireGuard does not accept");
        }
    }
    let missing = if !private_key {
        "a PrivateKey"
    } else if !address {
        "an Address"
    } else if peers.is_empty() {
        "a [Peer] section"
    } else if peers.iter().any(|p| !p.key) {
        "a PublicKey for each peer"
    } else if peers.iter().any(|p| !p.ips) {
        "AllowedIPs for each peer"
    } else if !peers.iter().any(|p| p.endpoint) {
        "an Endpoint, the address of the VPN server"
    } else {
        // WireGuard's own condition: docs/netquirk.md in wireguard-windows.
        return Ok(peers.len() == 1 && peers[0].everything && !table_off);
    };
    Err(format!("the configuration is missing {missing}"))
}

/// 32 bytes in base64 are always 43 characters and one `=`.
fn is_key(value: &str) -> bool {
    value.len() == 44
        && value.strip_suffix('=').is_some_and(|v| v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/'))
}

/// The length of an address prefix such as 10.0.0.0/8. A bare address covers only itself.
fn prefix(value: &str) -> Option<u8> {
    let (ip, len) = value.split_once('/').map_or((value, None), |(ip, len)| (ip, Some(len)));
    let max = if ip.parse::<IpAddr>().ok()?.is_ipv4() { 32 } else { 128 };
    len.map_or(Some(max), |l| l.parse().ok()).filter(|&l| l <= max)
}

fn is_endpoint(value: &str) -> bool {
    value.rsplit_once(':').is_some_and(|(host, port)| {
        let host_ok = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            Some(v6) => v6.split('%').next().unwrap().parse::<Ipv6Addr>().is_ok(),
            None => !host.is_empty() && !host.contains([':', '[', ']']),
        };
        host_ok && port.parse::<u16>().is_ok()
    })
}

/// The state of the tunnel's service, or None when there is none. Works without administrator rights.
fn tunnel_state() -> io::Result<Option<u32>> {
    // SAFETY: both handles are checked, used and closed here, and the name outlives the call.
    unsafe {
        let manager = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if manager.is_null() {
            return Err(io::Error::last_os_error());
        }
        let service = OpenServiceW(manager, win::wide(SERVICE).as_ptr(), SERVICE_QUERY_STATUS);
        let result = if service.is_null() {
            let e = io::Error::last_os_error();
            if is_error(&e, ERROR_SERVICE_DOES_NOT_EXIST) { Ok(None) } else { Err(e) }
        } else {
            let mut status = SERVICE_STATUS::default();
            let ok = QueryServiceStatus(service, &mut status);
            let result = if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(Some(status.dwCurrentState)) };
            CloseServiceHandle(service);
            result
        };
        CloseServiceHandle(manager);
        result
    }
}

fn os_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

/// The text of an error, also for Holdfast's own codes, which Windows has no words for.
fn plain(e: &io::Error) -> String {
    match e.raw_os_error().map(|c| c as u32) {
        Some(code) if code & OWN != 0 => os_error(code & !OWN).to_string(),
        _ => e.to_string(),
    }
}

/// What the elevated copy ends with. 0 would look like success, and "cancelled" like a declined prompt.
fn exit_code(e: &io::Error) -> i32 {
    match e.raw_os_error().map(|c| c as u32) {
        None | Some(0 | ERROR_CANCELLED) => ERROR_GEN_FAILURE as i32,
        Some(code) => code as i32,
    }
}

fn is_error(e: &io::Error, code: u32) -> bool {
    e.raw_os_error() == Some(code as i32)
}

/// A Windows path cannot contain quotes, so quoting each argument is enough.
fn elevated_args(args: &[&str]) -> String {
    let quoted: String = args.iter().map(|a| format!("\"{a}\" ")).collect();
    format!("vpn {quoted}{ELEVATED}")
}

/// Runs Holdfast again as administrator with these arguments and waits for it.
fn elevate(args: &str) -> io::Result<()> {
    let (verb, exe, args) = (win::wide("runas"), win::wide(std::env::current_exe()?), win::wide(args));
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    info.lpVerb = verb.as_ptr();
    info.lpFile = exe.as_ptr();
    info.lpParameters = args.as_ptr();
    let mut code = 0;
    // SAFETY: the strings outlive the call, and the process handle is checked, used and closed here.
    unsafe {
        if ShellExecuteExW(&mut info) == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.hProcess.is_null() {
            return Err(os_error(ERROR_GEN_FAILURE));
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        let read = GetExitCodeProcess(info.hProcess, &mut code);
        let error = io::Error::last_os_error();
        CloseHandle(info.hProcess);
        if read == 0 {
            return Err(error);
        }
    }
    if code == 0 { Ok(()) } else { Err(os_error(code)) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    /// A made-up key with the right shape.
    fn key() -> String {
        "Ab+/".repeat(10) + "Abc="
    }

    fn config() -> String {
        format!(
            "[Interface]\r\nPrivateKey = {0}\r\nAddress = 10.2.0.2/32, fd00::2/128\r\nDNS = 10.2.0.1, lan # home\r\n\r\n\
             [Peer]\r\nPublicKey = {0}\r\nPresharedKey={0}\r\nAllowedIPs = 0.0.0.0/0, ::/0\r\n\
             Endpoint = vpn.example.com:51820\r\nPersistentKeepalive = 25\r\n",
            key()
        )
    }

    #[test]
    fn real_configurations_are_accepted() {
        assert_eq!(check_config(&config()), Ok(true));
        for (from, to) in [
            ("[Peer]", "[PEER]"),
            ("vpn.example.com:51820", "[2001:db8::1]:51820"),
            ("vpn.example.com:51820", "192.0.2.1:51820"),
            ("PersistentKeepalive = 25", "persistentkeepalive = off"),
            ("DNS", "MTU = 1420\nListenPort = 0\nDNS"),
        ] {
            assert_eq!(check_config(&config().replace(from, to)), Ok(true), "{to}");
        }
    }

    #[test]
    fn the_kill_switch_is_only_promised_when_wireguard_turns_it_on() {
        let split = config().replace("0.0.0.0/0, ::/0", "0.0.0.0/1, 128.0.0.0/1");
        assert_eq!(check_config(&split), Ok(false));
        let second = format!("{}[Peer]\nPublicKey = {}\nAllowedIPs = 10.0.0.0/8\n", config(), key());
        assert_eq!(check_config(&second), Ok(false));
        assert_eq!(check_config(&config().replace("DNS", "Table = off\nDNS")), Ok(false));
    }

    #[test]
    fn broken_configurations_are_refused_without_showing_the_key() {
        let key = key();
        let short = &key[1..];
        for (from, to, why) in [
            (format!("PrivateKey = {key}"), format!("PrivateKey = {short}"), "line 2 "),
            (format!("PrivateKey = {key}"), key.clone(), "line 2 "),
            (format!("PrivateKey = {key}"), String::new(), "missing a PrivateKey"),
            ("[Interface]".into(), String::new(), "line 2 "),
            ("Address = 10.2.0.2/32, fd00::2/128".into(), String::new(), "missing an Address"),
            ("10.2.0.2/32".into(), "10.2.0.2/33".into(), "line 3 "),
            ("10.2.0.2/32".into(), "10.2.0/24".into(), "line 3 "),
            (format!("PublicKey = {key}"), String::new(), "missing a PublicKey"),
            ("AllowedIPs = 0.0.0.0/0, ::/0".into(), String::new(), "missing AllowedIPs"),
            ("Endpoint = vpn.example.com:51820".into(), String::new(), "missing an Endpoint"),
            (":51820".into(), String::new(), "line 10 "),
            (":51820".into(), ":99999".into(), "line 10 "),
            ("vpn.example.com".into(), "2001:db8::1".into(), "line 10 "),
            ("DNS".into(), "MTU = 100\nDNS".into(), "line 4 "),
            ("DNS".into(), "PostUp = calc.exe\nDNS".into(), "runs a command"),
        ] {
            let error = check_config(&config().replacen(&from, &to, 1)).unwrap_err();
            assert!(error.contains(why), "{to:?} gave {error:?}");
            assert!(!error.contains(short), "{error}");
        }
        assert!(check_config(config().split("[Peer]").next().unwrap()).unwrap_err().contains("[Peer]"));
    }

    /// Plays WireGuard: each command and each look at the service is answered from a list.
    fn play(states: &[Option<u32>], on: bool) -> (io::Result<()>, Vec<String>) {
        let (result, ran, _) = play_failing(states, "", |run, state, log| {
            if on { turn_on(Path::new(r"C:\A B\holdfast.conf"), run, state, || {}, log) } else { turn_off(run, state, || {}) }
        });
        (result, ran)
    }

    type Run<'a> = &'a dyn Fn(&[&OsStr]) -> io::Result<()>;
    type State<'a> = &'a dyn Fn() -> io::Result<Option<u32>>;

    /// Commands named in `failing` fail. Also returns what was logged.
    fn play_failing(
        states: &[Option<u32>],
        failing: &str,
        act: impl Fn(Run, State, &dyn Fn(String)) -> io::Result<()>,
    ) -> (io::Result<()>, Vec<String>, String) {
        let (ran, next, logged) = (RefCell::new(Vec::new()), Cell::new(0), RefCell::new(String::new()));
        let run = |args: &[&OsStr]| {
            ran.borrow_mut().push(args.iter().map(|a| a.to_str().unwrap()).collect::<Vec<_>>().join(" "));
            let name = args[0].to_str().unwrap();
            if failing.contains(name) { Err(io::Error::other(format!("{name} broke"))) } else { Ok(()) }
        };
        let state = || {
            let i = next.replace(next.get() + 1);
            Ok(states[i.min(states.len() - 1)])
        };
        let result = act(&run, &state, &|text| logged.borrow_mut().push_str(&text));
        (result, ran.into_inner(), logged.into_inner())
    }

    fn connect_failing(states: &[Option<u32>], failing: &str) -> (io::Error, Vec<String>, String) {
        let (result, ran, logged) =
            play_failing(states, failing, |run, state, log| turn_on(Path::new(r"C:\A B\holdfast.conf"), run, state, || {}, log));
        (result.unwrap_err(), ran, logged)
    }

    const INSTALL: &str = r"/installtunnelservice C:\A B\holdfast.conf";
    const UNINSTALL: &str = "/uninstalltunnelservice holdfast";

    #[test]
    fn connecting_waits_until_the_tunnel_runs() {
        for before in [None, Some(SERVICE_STOPPED)] {
            let (result, ran) = play(&[before, Some(SERVICE_START_PENDING), Some(SERVICE_RUNNING)], true);
            assert!(result.is_ok());
            assert_eq!(ran, [INSTALL]);
        }
        let (result, ran) = play(&[Some(SERVICE_START_PENDING), Some(SERVICE_RUNNING)], true);
        assert!(result.is_ok() && ran.is_empty(), "one that is starting is left alone");
    }

    #[test]
    fn a_tunnel_that_fails_to_start_is_removed() {
        let (result, ran) = play(&[None, Some(SERVICE_START_PENDING), Some(SERVICE_STOPPED), Some(SERVICE_STOPPED), None], true);
        assert!(is_error(&result.unwrap_err(), STOPPED_EARLY));
        assert_eq!(ran, [INSTALL, UNINSTALL]);
        let mut slow = vec![Some(SERVICE_START_PENDING); 302];
        (slow[0], slow[301]) = (None, Some(SERVICE_STOP_PENDING));
        slow.push(None);
        let (result, ran) = play(&slow, true);
        assert!(is_error(&result.unwrap_err(), TOO_SLOW));
        assert_eq!(ran, [INSTALL, UNINSTALL]);
    }

    #[test]
    fn a_failed_install_leaves_no_tunnel_behind() {
        let (error, ran, _) = connect_failing(&[None, Some(SERVICE_STOPPED), None], "/installtunnelservice");
        assert_eq!(ran, [INSTALL, UNINSTALL]);
        assert_eq!(error.to_string(), "/installtunnelservice broke", "the reason survives a clean removal");
        let (_, ran, _) = connect_failing(&[None], "/installtunnelservice");
        assert_eq!(ran, [INSTALL], "nothing was installed, so there is nothing to remove");
    }

    #[test]
    fn a_tunnel_that_could_not_be_removed_is_never_called_off() {
        let left = [None, Some(SERVICE_STOPPED)];
        for failing in ["/installtunnelservice /uninstalltunnelservice", "/uninstalltunnelservice", "/installtunnelservice", ""] {
            let (error, ran, logged) = connect_failing(&left, failing);
            assert_eq!(ran, [INSTALL, UNINSTALL]);
            let told = explain(&error);
            assert!(!told.contains("turned off") && told.contains("vpn disconnect"), "{failing:?} told {told:?}");
            for command in failing.split_whitespace() {
                assert!(logged.contains(&format!("{command} broke")), "{logged:?}");
            }
        }
        // The removal reports an error, but the tunnel is gone all the same.
        let gone = [None, Some(SERVICE_STOPPED), Some(SERVICE_STOPPED), None];
        assert!(explain(&connect_failing(&gone, "/uninstalltunnelservice").0).contains("turned off"));
    }

    #[test]
    fn waiting_for_the_server_tells_silence_from_a_failed_look_and_a_dead_tunnel() {
        let wait = |states: &[Option<u32>], look: &dyn Fn() -> io::Result<Option<u64>>| {
            play_failing(states, "", |run, state, log| wait_for_server(look, run, state, || {}, log))
        };
        let on = [Some(SERVICE_RUNNING)];
        let broken = || Err(io::Error::other("wg broke"));

        let (result, _, logged) = wait(&on, &|| Ok(None));
        assert!(connected(result).unwrap().contains("the server has not answered yet"));
        assert_eq!(logged, "");

        let (result, ran, logged) = wait(&on, &broken);
        let told = connected(result).unwrap();
        assert!(told.contains("The VPN is on") && !told.contains("has not answered"), "{told}");
        assert!(ran.is_empty() && logged.contains("wg broke"), "{logged:?}");

        let tries = Cell::new(0);
        let late = || if tries.replace(tries.get() + 1) == 0 { broken() } else { Ok(Some(1)) };
        assert!(wait(&on, &late).0.is_ok(), "one failed look is not the end");

        let died = [Some(SERVICE_RUNNING), Some(SERVICE_STOPPED), Some(SERVICE_STOPPED), None];
        for look in [&broken as &dyn Fn() -> _, &|| Ok(None)] {
            let (result, ran, _) = wait(&died, look);
            assert!(connected(result).unwrap_err().contains("turned off"));
            assert_eq!(ran, [UNINSTALL]);
        }
    }

    #[test]
    fn the_vpn_is_only_called_on_while_its_service_runs() {
        let answers = || Ok(Some(1));
        let silent = || Ok(None);
        let broken = || Err(io::Error::other("wg broke"));
        for look in [&answers as &dyn Fn() -> io::Result<Option<u64>>, &silent, &broken] {
            let not_on = |(result, ran, logged): (io::Result<()>, Vec<String>, String), why: &str| {
                let told = connected(result).unwrap_err();
                assert!(told.contains("could not confirm that the VPN is running"), "{told}");
                assert!(ran.is_empty() && logged.contains(why), "{logged:?}");
            };
            for stuck in [SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_PAUSED] {
                let act = |run: Run, state: State, log: &dyn Fn(String)| wait_for_server(look, run, state, || {}, log);
                not_on(play_failing(&[Some(stuck)], "", act), &format!("state {stuck}"));
            }
            let unknown = || Err(io::Error::other("no look at the service"));
            not_on(play_failing(&[None], "", |run, _, log| wait_for_server(look, run, unknown, || {}, log)), "no look at the service");
        }

        // It ran at first, but closes while the server stays silent.
        let closing = [Some(SERVICE_RUNNING), Some(SERVICE_STOP_PENDING)];
        let (result, ..) = play_failing(&closing, "", |run, state, log| wait_for_server(silent, run, state, || {}, log));
        assert!(connected(result).is_err());

        // The server answered, but the tunnel has closed since.
        let gone = [Some(SERVICE_STOPPED), Some(SERVICE_STOPPED), None];
        let (result, ran, _) = play_failing(&gone, "", |run, state, log| wait_for_server(answers, run, state, || {}, log));
        assert!(connected(result).unwrap_err().contains("turned off"));
        assert_eq!(ran, [UNINSTALL]);

        // An answer counts once the service is confirmed to run.
        let late = [Some(SERVICE_START_PENDING), Some(SERVICE_RUNNING)];
        let (result, ..) = play_failing(&late, "", |run, state, log| wait_for_server(answers, run, state, || {}, log));
        assert!(connected(result).unwrap().contains("the server answered"));
    }

    #[test]
    fn disconnecting_waits_until_the_tunnel_is_gone() {
        let (result, ran) = play(&[Some(SERVICE_RUNNING), Some(SERVICE_STOP_PENDING), None], false);
        assert!(result.is_ok());
        assert_eq!(ran, [UNINSTALL]);
        let (result, ran) = play(&[None], false);
        assert!(result.is_ok() && ran.is_empty());
        let (result, _) = play(&[Some(SERVICE_RUNNING)], false);
        assert!(is_error(&result.unwrap_err(), TOO_SLOW), "still on must not look like off");
    }

    #[test]
    fn a_tunnel_that_only_stopped_is_not_called_off() {
        let (result, _) = play(&[Some(SERVICE_RUNNING), Some(SERVICE_STOPPED)], false);
        assert!(is_error(&result.unwrap_err(), TOO_SLOW), "it would start again with Windows");
        let (result, ran) = play(&[Some(SERVICE_STOPPED), Some(SERVICE_STOPPED), None], false);
        assert!(result.is_ok());
        assert_eq!(ran, [UNINSTALL]);
    }

    #[test]
    fn an_error_from_windows_cannot_pass_for_a_result_of_holdfast() {
        // The way through the elevated copy: out as an exit code, and back in as an error.
        let back = |e: io::Error| os_error(exit_code(&e) as u32);
        for (windows, own) in [
            (WAIT_TIMEOUT, NO_ANSWER),
            (ERROR_READ_FAULT, ANSWER_UNKNOWN),
            (ERROR_PROCESS_ABORTED, STOPPED_EARLY),
            (ERROR_SERVICE_EXISTS, NOT_REMOVED),
            (ERROR_SERVICE_NOT_ACTIVE, NOT_CONFIRMED),
            (ERROR_SERVICE_REQUEST_TIMEOUT, TOO_SLOW),
        ] {
            assert_eq!(connected(Err(back(os_error(windows)))), Err(os_error(windows).to_string()));
            assert_ne!(connected(Err(back(os_error(own)))), connected(Err(os_error(windows))));
            assert_eq!(plain(&os_error(own)), os_error(windows).to_string());
        }
        assert!(connected(Err(back(os_error(NO_ANSWER)))).unwrap().contains("has not answered yet"));
        for unclear in [os_error(0), os_error(ERROR_CANCELLED), io::Error::other("no code")] {
            assert!(explain(&back(unclear)).contains("the administrator step failed"));
        }
    }

    #[test]
    fn uninstalling_removes_the_tunnel_and_the_stored_key() {
        let root = std::env::temp_dir().join(format!("holdfast vpn uninstall {}", std::process::id()));
        let config = root.join("vpn").join("holdfast.conf");
        let clean = |states: &[Option<u32>], failing: &str| {
            std::fs::create_dir_all(config.parent().unwrap()).unwrap();
            std::fs::write(&config, "secret").unwrap();
            let (result, ran, _) = play_failing(states, failing, |run, state, _| remove_all(&config, run, state, || {}));
            assert!(!config.parent().unwrap().exists() && root.exists(), "only the VPN's own folder goes");
            (result, ran)
        };
        let (result, ran) = clean(&[Some(SERVICE_RUNNING), Some(SERVICE_STOP_PENDING), None], "");
        assert!(result.is_ok());
        assert_eq!(ran, [UNINSTALL]);

        let (result, ran) = clean(&[None], "");
        assert!(result.is_ok() && ran.is_empty(), "no tunnel, so nothing to turn off");

        // The key goes even when the tunnel stays, and the caller hears why.
        let (result, _) = clean(&[Some(SERVICE_RUNNING)], "/uninstalltunnelservice");
        assert!(result.unwrap_err().to_string().contains("could not be turned off: /uninstalltunnelservice broke"));

        let nothing = play_failing(&[None], "", |run, state, _| remove_all(&config, run, state, || {})).0;
        assert!(nothing.is_ok(), "no VPN was ever set up");

        // A file in place of the folder cannot be removed as one.
        std::fs::write(root.join("vpn"), "").unwrap();
        let stuck = play_failing(&[Some(SERVICE_RUNNING)], "/uninstalltunnelservice", |run, state, _| {
            remove_all(&config, run, state, || {})
        });
        std::fs::remove_dir_all(&root).unwrap();
        let told = stuck.0.unwrap_err().to_string();
        assert!(told.contains("could not be turned off") && told.contains("could not be deleted"), "{told}");
    }

    #[test]
    fn a_silent_server_is_noticed() {
        assert_eq!(newest_handshake("keyA=\t0\n"), None);
        assert_eq!(newest_handshake(""), None);
        assert_eq!(newest_handshake("keyA=\t0\nkeyB=\t1767000000\nkeyC=\t1766000000\n"), Some(1_767_000_000));
    }

    #[test]
    fn a_missing_client_is_explained() {
        assert!(find_client(Path::new(r"C:\no such folder")).unwrap_err().contains("wireguard.com/install"));
    }

    #[test]
    fn a_failed_program_passes_on_its_error() {
        let error = run(&win::system32("cmd.exe"), &["/c", "echo Access is denied.>&2& exit 1"].map(OsStr::new)).unwrap_err();
        assert_eq!(error.to_string(), "Access is denied.");
    }

    #[test]
    fn a_failed_program_cannot_put_a_key_or_a_flood_into_the_logs() {
        let key = key();
        let spaced: String = key.chars().flat_map(|c| [c, '\0']).collect();
        for leak in [key.clone(), key[1..].into(), format!("PrivateKey={key}"), spaced] {
            let text = safe_text(&format!("Key is not valid: `{leak}'\r\n\x1b[31mtry again"));
            assert!(!text.contains(&key[1..9]) && !text.contains(&key[30..40]), "{text}");
            assert!(text.starts_with("Key is not valid: `[redacted]'") && text.ends_with("try again"), "{text}");
            assert!(!text.contains(char::is_control), "{text:?}");
        }
        assert!(safe_text(&"so many words ".repeat(1000)).chars().count() <= 300);
        // Through the real path, so that the filter cannot be left out of it.
        let echo = format!("echo {key}>&2& exit 1");
        let error = run(&win::system32("cmd.exe"), &["/c", &echo].map(OsStr::new)).unwrap_err();
        assert_eq!(error.to_string(), "[redacted]");
    }

    #[test]
    fn half_a_key_is_hidden_but_long_words_and_paths_are_not() {
        // A synthetic 32-byte key, not a real one: base64 of made-up text.
        let key = "MjAyNkhlbGxvV29ybGREaXN0YW5jZUtleU5vdFJlYWw=";
        let (a, b) = key.split_at(22);
        assert_eq!(safe_text(&format!("Invalid key: {a} {b}")), "Invalid key: [redacted] [redacted]");
        for harmless in [
            "wireguard /uninstalltunnelservice failed",
            "Uninstalltunnelservice failed",
            r"C:\Program Files\WireGuard\Data\Configurations\holdfast.conf.dpapi was not found",
        ] {
            assert_eq!(safe_text(harmless), harmless);
        }
    }

    #[test]
    fn paths_with_spaces_survive_elevation() {
        assert_eq!(elevated_args(&["import", r"C:\A B\my.conf"]), r#"vpn "import" "C:\A B\my.conf" --elevated"#);
    }

    #[test]
    fn other_users_cannot_read_the_stored_key() {
        if service::is_admin() {
            return; // Administrators may read it.
        }
        let dir = std::env::temp_dir().join(format!("holdfast vpn {}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("holdfast.conf");
        assert!(!is_imported(&file));
        std::fs::write(&file, "secret").unwrap();
        lock_folder(&dir).unwrap();
        let read = std::fs::read(&file);
        let (found, absent) = (is_imported(&file), is_imported(&dir.join("other.conf")));
        run(&win::system32("icacls.exe"), &[dir.as_ref(), "/reset".as_ref()]).unwrap();
        run(&win::system32("icacls.exe"), &[file.as_ref(), "/reset".as_ref()]).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(read.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert!(found && !absent, "a normal user can still tell whether a VPN is set up");
    }

    #[test]
    fn locking_removes_what_others_were_granted_before() {
        let dir = std::env::temp_dir().join(format!("holdfast vpn grants {}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let icacls = |path: &Path, args: &[&str]| {
            let args: Vec<&OsStr> = [path.as_os_str()].into_iter().chain(args.iter().map(OsStr::new)).collect();
            run(&win::system32("icacls.exe"), &args).unwrap();
        };
        // Users, and Everyone.
        icacls(&dir, &["/grant", "*S-1-5-32-545:(OI)(CI)R", "*S-1-1-0:(OI)(CI)R"]);
        let file = dir.join("holdfast.conf");
        std::fs::write(&file, "secret").unwrap();
        let before = security(&dir, DACL_SECURITY_INFORMATION).unwrap();
        let locked = lock_folder(&dir);
        let (after, read) = (security(&dir, DACL_SECURITY_INFORMATION).unwrap(), std::fs::read(&file));
        icacls(&dir, &["/reset"]);
        icacls(&file, &["/reset"]);
        std::fs::remove_dir_all(&dir).unwrap();
        locked.unwrap();
        assert!(before.contains(";;;BU)") && before.contains(";;;WD)"), "{before}");
        assert!(after.starts_with("D:P"), "{after}");
        assert_eq!(after.split_once('(').unwrap().1, "A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        if !service::is_admin() {
            assert_eq!(read.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn only_windows_administrators_and_the_current_user_are_trusted_owners() {
        for trusted in ["O:SY", "O:BA", "O:S-1-5-18", "O:S-1-5-32-544"] {
            assert!(is_trusted_owner(trusted), "{trusted}");
        }
        // The current user is trusted.
        let current = current_user_owner();
        if !current.is_empty() {
            assert!(is_trusted_owner(&current), "{current}");
        }
        // A different user, Users, Everyone, longer SIDs that start like a trusted one, and no owner at all.
        for other in ["O:S-1-5-21-1-2-3-1001", "O:BU", "O:WD", "O:S-1-5-180", "O:S-1-5-32-5440", "O:", ""] {
            assert!(!is_trusted_owner(other), "{other}");
        }
    }

    #[test]
    fn the_owner_check_accepts_the_current_user() {
        // Verify that the current user's SID is recognized as trusted.
        // The integration test (save_config in a folder owned by the current user) requires
        // specific permissions that are hard to set up in a unit test, so we verify the logic here.
        let current = current_user_owner();
        if current.is_empty() {
            return; // Could not read the current user's SID; skip.
        }
        assert!(is_trusted_owner(&current), "current user {} should be trusted", current);
    }

    #[test]
    fn a_key_is_not_saved_below_a_folder_of_another_owner() {
        // System32 belongs to TrustedInstaller, which is not on the list.
        let foreign = win::system32("holdfast vpn test");
        let error = save_config(&foreign.join("holdfast.conf"), "secret").unwrap_err().to_string();
        assert!(error.contains("does not belong to Windows") && error.contains("was not saved"), "{error}");
        assert!(!foreign.exists(), "refused before anything was created");
    }

    #[test]
    fn a_configuration_in_a_folder_of_another_owner_is_not_used() {
        let (result, ran, _) = play_failing(&[None, Some(SERVICE_RUNNING)], "", |run, state, log| {
            connect(&win::system32("holdfast.conf"), run, state, || {}, log)
        });
        let error = result.unwrap_err().to_string();
        assert!(error.contains("does not belong to Windows") && error.contains("was not turned on"), "{error}");
        assert!(ran.is_empty(), "{ran:?}");

        let own = std::env::temp_dir().join(format!("holdfast vpn owner {}", std::process::id()));
        std::fs::create_dir_all(&own).unwrap();
        let stored = own.join("holdfast.conf.dpapi");
        write_config(&stored, &config()).unwrap();
        let (result, ran, _) = play_failing(&[None, None, Some(SERVICE_RUNNING)], "", |run, state, log| {
            connect_checked(&stored, |p, why| check_owner(p.parent().unwrap(), why), run, state, || {}, log)
        });
        std::fs::remove_dir_all(&own).unwrap();
        assert!(result.is_ok() && ran.len() == 1, "a trusted folder still connects");
    }

    #[test]
    fn a_plain_configuration_is_encrypted_before_it_is_used() {
        let dir = std::env::temp_dir().join(format!("holdfast vpn migrate {}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (stored, old) = (dir.join("holdfast.conf.dpapi"), dir.join("holdfast.conf"));
        std::fs::write(&old, config()).unwrap();
        assert!(is_imported(&stored), "an older configuration still counts as set up");
        let turn_on = || {
            play_failing(&[None, None, Some(SERVICE_RUNNING)], "", |run, state, log| {
                connect_checked(&stored, |p, why| check_owner(p.parent().unwrap(), why), run, state, || {}, log)
            })
        };
        let (result, ran, _) = turn_on();
        result.unwrap();
        assert_eq!(ran, [format!("/installtunnelservice {}", stored.display())], "WireGuard gets the encrypted file");
        assert!(!old.exists(), "the plain copy is gone");
        let data = std::fs::read(&stored).unwrap();
        assert!(!data.windows(8).any(|w| key().as_bytes().windows(8).any(|k| k == w)), "no part of the key is readable");
        assert_eq!(unprotect(&data).unwrap(), config().into_bytes(), "nothing is lost");
        assert!(turn_on().0.is_ok(), "and again without a plain copy");

        // A crash after encrypting leaves both.
        std::fs::write(&old, config()).unwrap();
        assert!(turn_on().0.is_ok() && !old.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_damaged_configuration_never_reaches_wireguard() {
        let dir = std::env::temp_dir().join(format!("holdfast vpn damaged {}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (stored, old) = (dir.join("holdfast.conf.dpapi"), dir.join("holdfast.conf"));
        let good = protect(config().as_bytes()).unwrap();
        let mut flipped = good.clone();
        *flipped.last_mut().unwrap() ^= 1;
        let bad_key = config().replacen(&key(), &key()[1..], 1);
        let half = good[..good.len() / 2].to_vec();
        for data in [flipped, half, Vec::new(), config().into_bytes(), protect(bad_key.as_bytes()).unwrap(), protect(b"\xff").unwrap()] {
            std::fs::write(&stored, &data).unwrap();
            std::fs::write(&old, config()).unwrap();
            for state in [None, Some(SERVICE_STOPPED)] {
                let (result, ran, logged) = play_failing(&[state, state, Some(SERVICE_RUNNING)], "", |run, state, log| {
                    connect_checked(&stored, |p, why| check_owner(p.parent().unwrap(), why), run, state, || {}, log)
                });
                let told = result.unwrap_err().to_string();
                assert!(told.contains("damaged") && told.contains("Import it again"), "{told}");
                assert!(!told.contains(&key()[1..9]) && logged.is_empty(), "{told}");
                assert!(ran.is_empty(), "{ran:?}");
            }
            assert!(old.exists() && std::fs::read(&stored).unwrap() == data, "nothing is deleted or replaced");
        }
        // The same for a plain one from an older version.
        std::fs::remove_file(&stored).unwrap();
        std::fs::write(&old, &bad_key).unwrap();
        assert!(ready(&stored).is_err() && old.exists() && !stored.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn migration_and_connect_revalidate_and_restore_restrictive_acl() {
        let dir = std::env::temp_dir().join(format!("holdfast vpn acl revalidate {}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let icacls = |path: &Path, args: &[&str]| {
            let args: Vec<&OsStr> = [path.as_os_str()].into_iter().chain(args.iter().map(OsStr::new)).collect();
            run(&win::system32("icacls.exe"), &args).unwrap();
        };
        let (stored, old) = (dir.join("holdfast.conf.dpapi"), dir.join("holdfast.conf"));
        std::fs::write(&old, config()).unwrap();
        // Loosen both folder and file with explicit Users + Everyone read grants.
        icacls(&dir, &["/grant", "*S-1-5-32-545:(OI)(CI)R", "*S-1-1-0:(OI)(CI)R"]);
        icacls(&old, &["/inheritance:d"]);
        icacls(&old, &["/grant", "*S-1-5-32-545:R", "*S-1-1-0:R"]);
        assert!(!is_locked(&security(&dir, DACL_SECURITY_INFORMATION).unwrap()));
        assert!(!is_file_locked(&security(&old, DACL_SECURITY_INFORMATION).unwrap()));

        // Real ensure_config_locked restores both folder and file DACLs to SYSTEM + Administrators only.
        ensure_config_locked(&stored, NOT_ENCRYPTED).unwrap();
        let dir_after = security(&dir, DACL_SECURITY_INFORMATION).unwrap();
        let file_after = security(&old, DACL_SECURITY_INFORMATION).unwrap();

        // Reset permissions to test connect() restoring a drifted DACL directly.
        icacls(&dir, &["/reset"]);
        icacls(&old, &["/reset"]);
        icacls(&dir, &["/grant", "*S-1-1-0:(OI)(CI)R"]);
        assert!(!is_locked(&security(&dir, DACL_SECURITY_INFORMATION).unwrap()));
        let (connect_res, ran, _) = play_failing(&[None, None, Some(SERVICE_RUNNING)], "", |run, state, log| {
            connect(&stored, run, state, || {}, log)
        });
        let dir_after_connect = security(&dir, DACL_SECURITY_INFORMATION).unwrap();

        // Clean up temp folder regardless of privilege level.
        icacls(&dir, &["/reset"]);
        if old.exists() {
            icacls(&old, &["/reset"]);
        }
        if stored.exists() {
            icacls(&stored, &["/reset"]);
        }
        std::fs::remove_dir_all(&dir).unwrap();

        assert!(is_locked(&dir_after), "folder DACL must be restored: {dir_after}");
        assert!(is_file_locked(&file_after), "file DACL must be restored: {file_after}");
        assert!(is_locked(&dir_after_connect), "connect must restore drifted folder DACL: {dir_after_connect}");
        if service::is_admin() {
            connect_res.unwrap();
            assert_eq!(ran.len(), 1);
        } else {
            // Non-admin cannot read inside the newly locked SY+BA folder, so connect fails closed and never runs WireGuard.
            assert!(connect_res.is_err());
            assert!(ran.is_empty());
        }
    }

    #[test]
    fn migration_and_connect_refuse_to_proceed_when_acl_check_fails() {
        let dir = std::env::temp_dir().join(format!("holdfast vpn acl fail {}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (stored, old) = (dir.join("holdfast.conf.dpapi"), dir.join("holdfast.conf"));
        std::fs::write(&old, config()).unwrap();

        let fail_acl = |_: &Path, _: &str| Err(io::Error::other("ACL could not be restored"));
        let mig_err = protect_stored_checked(&stored, || Ok(None), fail_acl).unwrap_err();
        assert!(mig_err.to_string().contains("ACL could not be restored"));
        assert!(!stored.exists() && old.exists(), "migration must not write dpapi or delete plain config on ACL failure");

        let (conn_res, ran, _) = play_failing(&[None, Some(SERVICE_RUNNING)], "", |run, state, log| {
            connect_checked(&stored, fail_acl, run, state, || {}, log)
        });
        assert!(conn_res.unwrap_err().to_string().contains("ACL could not be restored"));
        assert!(ran.is_empty() && !stored.exists(), "connect must not migrate or launch WireGuard on ACL failure");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn vpn_view_reserves_active_health_for_confirmed_handshake() {
        // Non-admin running tunnel is RunningUnverified, never Active.
        let unverified = classify_view(Ok(Some(SERVICE_RUNNING)), false, || Ok(Some(90)), Ok(()), Ok(true), 100);
        assert!(unverified.running);
        assert_eq!(unverified.health, VpnHealth::RunningUnverified);

        // Admin running tunnel with handshake is Active.
        let active = classify_view(Ok(Some(SERVICE_RUNNING)), true, || Ok(Some(90)), Ok(()), Ok(true), 100);
        assert_eq!(active.health, VpnHealth::Active);
        assert!(active.summary.contains("10 seconds ago"));

        // Admin running tunnel with no handshake or error is degraded (NoHandshake / HandshakeError).
        let silent = classify_view(Ok(Some(SERVICE_RUNNING)), true, || Ok(None), Ok(()), Ok(true), 100);
        assert_eq!(silent.health, VpnHealth::NoHandshake);
        let err = classify_view(Ok(Some(SERVICE_RUNNING)), true, || Err(io::Error::other("wg failed")), Ok(()), Ok(true), 100);
        assert_eq!(err.health, VpnHealth::HandshakeError);

        // Stopped with error, configured off, not configured, missing client, and SCM error are distinct.
        assert_eq!(classify_view(Ok(Some(SERVICE_STOPPED)), false, || Ok(None), Ok(()), Ok(true), 100).health, VpnHealth::StoppedWithError);
        assert_eq!(classify_view(Ok(None), false, || Ok(None), Ok(()), Ok(true), 100).health, VpnHealth::Configured);
        assert_eq!(classify_view(Ok(None), false, || Ok(None), Ok(()), Ok(false), 100).health, VpnHealth::NotConfigured);
        assert_eq!(classify_view(Ok(None), false, || Ok(None), Err("missing".into()), Ok(false), 100).health, VpnHealth::ClientMissing);
        assert_eq!(classify_view(Err("scm".into()), false, || Ok(None), Ok(()), Ok(true), 100).health, VpnHealth::Unavailable);
    }

    #[test]
    fn only_the_exact_permissions_count_as_locked() {
        assert!(is_locked("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)") && is_locked("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"));
        for weak in [
            "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)",
            "D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
            "D:PAI(A;;FA;;;SY)(A;;FA;;;BA)",
            "D:NO_ACCESS_CONTROL",
            "",
        ] {
            assert!(!is_locked(weak), "{weak}");
        }
        assert!(is_file_locked("D:P(A;;FA;;;SY)(A;;FA;;;BA)"));
        assert!(is_file_locked("D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)"));
        assert!(!is_file_locked("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)"));
        assert!(!is_file_locked("D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;;FR;;;WD)"));
    }
}
