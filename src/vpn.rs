//! Runs one WireGuard tunnel through the official WireGuard for Windows program, which brings its own signed driver.
//! It turns a configuration file into a Windows service: https://github.com/WireGuard/wireguard-windows/blob/master/docs/enterprise.md
use crate::{service, store, win};
use std::ffi::OsStr;
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::ptr::null;
use std::time::Duration;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::*;

/// WireGuard names the tunnel after its file, `holdfast.conf`.
const NAME: &str = "holdfast";
const SERVICE: &str = "WireGuardTunnel$holdfast";
const ELEVATED: &str = "--elevated";
const USAGE: &str = "use holdfast vpn import <file>, connect, disconnect or status";

/// Returns what to tell the user. Asks for administrator rights when a change needs them.
pub fn command(args: &[String]) -> Result<String, String> {
    let mut args: Vec<&str> = args.iter().map(String::as_str).collect();
    // The elevated copy has no terminal, so its exit code carries the Windows error back.
    if args.last() == Some(&ELEVATED) {
        args.pop();
        let code = work(&args).map_or_else(
            |e| {
                store::log_event("warning", format!("VPN {} failed: {e}", args.first().unwrap_or(&"")));
                e.raw_os_error().unwrap_or(ERROR_GEN_FAILURE as i32)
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
            match change(&args) {
                Ok(()) => Ok("The VPN is on, and the server answered. It comes back after a restart until you disconnect.".into()),
                Err(e) if is_error(&e, WAIT_TIMEOUT) => Ok("The VPN is on, but the server has not answered yet. \
                    If the internet does not work, run holdfast vpn disconnect and check the configuration."
                    .into()),
                Err(e) => Err(explain(&e)),
            }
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

fn change(args: &[&str]) -> io::Result<()> {
    if service::is_admin() {
        return work(args);
    }
    println!("Windows will now ask for administrator permission.");
    elevate(&elevated_args(args))
}

/// The part that needs administrator rights.
fn work(args: &[&str]) -> io::Result<()> {
    let pause = || std::thread::sleep(Duration::from_millis(100));
    let run = |args: &[&OsStr]| run_client("wireguard.exe", args).map(|_| ());
    match args {
        ["import", file] => {
            let text = read_config(Path::new(file)).map_err(io::Error::other)?.0;
            let path = config_path().map_err(io::Error::other)?;
            let dir = path.parent().unwrap();
            std::fs::create_dir_all(dir)?;
            // Before the file exists, so the private key is never readable by other users.
            lock_folder(dir)?;
            store::write_atomic(&path, text.as_bytes())
        }
        ["connect"] => {
            turn_on(&config_path().map_err(io::Error::other)?, run, tunnel_state, pause)?;
            // WireGuard reports a running tunnel even when the server is wrong or down.
            for _ in 0..100 {
                // The VPN is on by now, so a failed look must not count as a failed connection.
                if matches!(handshake(), Ok(Some(_))) {
                    return Ok(());
                }
                pause();
            }
            Err(os_error(WAIT_TIMEOUT))
        }
        ["disconnect"] => turn_off(run, tunnel_state, pause),
        _ => Err(io::Error::other(USAGE)),
    }
}

fn turn_on(
    config: &Path,
    run: impl Fn(&[&OsStr]) -> io::Result<()>,
    state: impl Fn() -> io::Result<Option<u32>>,
    pause: impl Fn(),
) -> io::Result<()> {
    // One that Windows is already starting only needs waiting for. WireGuard replaces a stopped one itself.
    if matches!(state()?, None | Some(SERVICE_STOPPED)) {
        run(&["/installtunnelservice".as_ref(), config.as_ref()])?;
    }
    let result = (|| {
        for _ in 0..300 {
            match state()? {
                Some(SERVICE_RUNNING) => return Ok(()),
                None | Some(SERVICE_STOPPED) => return Err(os_error(ERROR_PROCESS_ABORTED)),
                _ => pause(),
            }
        }
        Err(os_error(ERROR_SERVICE_REQUEST_TIMEOUT))
    })();
    if result.is_err() {
        // Left installed, it would try again at every start of Windows.
        let _ = run(&["/uninstalltunnelservice".as_ref(), NAME.as_ref()]);
    }
    result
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
    // WireGuard returns before the tunnel has closed.
    for _ in 0..300 {
        if matches!(state()?, None | Some(SERVICE_STOPPED)) {
            return Ok(());
        }
        pause();
    }
    Err(os_error(ERROR_SERVICE_REQUEST_TIMEOUT))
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
        Some(ERROR_PROCESS_ABORTED) => "WireGuard could not start the VPN, so it was turned off again. Often the server's name \
            cannot be found, or another VPN is in the way. As administrator, wireguard /dumplog shows the reason"
            .into(),
        Some(ERROR_SERVICE_REQUEST_TIMEOUT) => "WireGuard took too long. Check holdfast vpn status".into(),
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
    Ok(programs.join("Holdfast").join("vpn").join(format!("{NAME}.conf")))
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
    config.try_exists().unwrap_or_else(|e| e.kind() == io::ErrorKind::PermissionDenied)
}

fn run_client(exe: &str, args: &[&OsStr]) -> io::Result<String> {
    let dir = client_dir().map_err(io::Error::other)?;
    find_client(&dir).map_err(io::Error::other)?;
    run(&dir.join(exe), args)
}

fn run(exe: &Path, args: &[&OsStr]) -> io::Result<String> {
    let out = win::hidden(exe).args(args).output()?;
    if !out.status.success() {
        return Err(io::Error::other(String::from_utf8_lossy(&out.stderr).trim().to_owned()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into())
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

/// Only Windows itself and administrators may open the folder, now and for files added later.
fn lock_folder(dir: &Path) -> io::Result<()> {
    // The numbers are SYSTEM and Administrators, whose names differ per Windows language.
    let rights = ["/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"].map(OsStr::new);
    let args: Vec<&OsStr> = [dir.as_os_str()].into_iter().chain(rights).collect();
    run(&win::system32("icacls.exe"), &args).map(|_| ())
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
        let (ran, next) = (RefCell::new(Vec::new()), Cell::new(0));
        let run = |args: &[&OsStr]| {
            ran.borrow_mut().push(args.iter().map(|a| a.to_str().unwrap()).collect::<Vec<_>>().join(" "));
            Ok(())
        };
        let state = || {
            let i = next.replace(next.get() + 1);
            Ok(states[i.min(states.len() - 1)])
        };
        let result = if on { turn_on(Path::new(r"C:\A B\holdfast.conf"), run, state, || {}) } else { turn_off(run, state, || {}) };
        (result, ran.into_inner())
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
        let (result, ran) = play(&[None, Some(SERVICE_START_PENDING), Some(SERVICE_STOPPED)], true);
        assert!(is_error(&result.unwrap_err(), ERROR_PROCESS_ABORTED));
        assert_eq!(ran, [INSTALL, UNINSTALL]);
        let (result, ran) = play(&[None, Some(SERVICE_START_PENDING)], true);
        assert!(is_error(&result.unwrap_err(), ERROR_SERVICE_REQUEST_TIMEOUT));
        assert_eq!(ran, [INSTALL, UNINSTALL]);
    }

    #[test]
    fn disconnecting_waits_until_the_tunnel_is_gone() {
        let (result, ran) = play(&[Some(SERVICE_RUNNING), Some(SERVICE_STOP_PENDING), None], false);
        assert!(result.is_ok());
        assert_eq!(ran, [UNINSTALL]);
        let (result, ran) = play(&[None], false);
        assert!(result.is_ok() && ran.is_empty());
        let (result, _) = play(&[Some(SERVICE_RUNNING)], false);
        assert!(is_error(&result.unwrap_err(), ERROR_SERVICE_REQUEST_TIMEOUT), "still on must not look like off");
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
}
