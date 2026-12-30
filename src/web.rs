//! Offline web warnings for URLs and a system-wide local DNS Web Shield on 127.0.0.53:53.
//! Captures and persists adapter DNS backups (keyed by InterfaceGuid + DHCP mode) BEFORE any adapter mutation,
//! validates upstream DNS replies per RFC 5452, and restores exact original DNS on disable or uninstall.
use crate::{service, store, win};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, ERROR_CANCELLED, ERROR_GEN_FAILURE};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};

pub const LISTEN_IP: &str = "127.0.0.53";
pub const LISTEN_ADDR: &str = "127.0.0.53:53";
const FALLBACK_DNS: &str = "9.9.9.9";
const UPSTREAMS: &[&str] = &["9.9.9.9:53", "1.1.1.1:53"];
const ELEVATED: &str = "--elevated";
const USAGE: &str = "use holdfast web enable, disable or status";

pub fn path() -> PathBuf {
    store::data_dir().join("domains.txt")
}

pub fn config_path() -> io::Result<PathBuf> {
    Ok(win::known_folder(&FOLDERID_ProgramFiles)?.join("Holdfast").join("web-shield.json"))
}

pub fn is_enabled() -> bool {
    config_path().is_ok_and(|p| p.exists())
}

#[derive(Default)]
pub struct Domains(HashSet<String>);

impl Domains {
    pub fn parse(source: &str) -> Result<Self, String> {
        let mut names = HashSet::new();
        for line in source.lines().map(str::trim).filter(|s| !s.is_empty() && !s.starts_with('#')) {
            if !line.contains('.') || line.len() > 253 || !line.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)) {
                return Err("invalid domain list".into());
            }
            names.insert(line.to_ascii_lowercase());
        }
        if names.is_empty() {
            return Err("empty domain list".into());
        }
        Ok(Self(names))
    }

    pub fn load() -> Self {
        std::fs::read_to_string(path()).map_err(|e| e.to_string()).and_then(|s| Self::parse(&s)).unwrap_or_else(|e| {
            store::log_event("warning", format!("Web warnings off: {e}"));
            Self::default()
        })
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_blocked(&self, host: &str) -> Option<&str> {
        if self.0.is_empty() {
            return None;
        }
        let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            return None;
        }
        let mut candidate = normalized.as_str();
        loop {
            if let Some(name) = self.0.get(candidate) {
                return Some(name);
            }
            let Some((_, rest)) = candidate.split_once('.') else { break };
            candidate = rest;
        }
        None
    }

    pub fn find(&self, text: &str) -> Option<&str> {
        if self.0.is_empty() {
            return None;
        }
        for (i, _) in text.match_indices("://") {
            let scheme = &text[..i];
            if !["http", "https"].iter().any(|s| scheme.get(i.saturating_sub(s.len())..).is_some_and(|v| v.eq_ignore_ascii_case(s))) {
                continue;
            }
            let authority = text[i + 3..].split(|c: char| c.is_whitespace() || "/\\?#\"'<>(),;|".contains(c)).next()?;
            let host = authority.rsplit('@').next()?.split(':').next()?;
            if let Some(hit) = self.is_blocked(host) {
                return Some(hit);
            }
        }
        None
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct AdapterBackup {
    #[serde(default)]
    guid: String,
    alias: String,
    #[serde(default)]
    dhcp: bool,
    servers: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct ShieldState {
    adapters: Vec<AdapterBackup>,
}

/// Read-only capture: inspects active IPv4 adapters and whether their DNS is static (registry NameServer) or DHCP.
const CAPTURE_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$adapters = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.InterfaceDescription -notmatch 'Loopback|WireGuard' })
$saved = @()
foreach ($a in $adapters) {
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($a.InterfaceGuid)"
    $staticNs = ''
    if (Test-Path $regPath) {
        $staticNs = (Get-ItemProperty -Path $regPath -Name NameServer -ErrorAction SilentlyContinue).NameServer
    }
    $staticList = @()
    if ($staticNs) {
        $staticList = @($staticNs -split '[,\s]+' | Where-Object { $_ -and $_ -ne $env:HF_LISTEN })
    }
    $saved += [PSCustomObject]@{
        guid = $a.InterfaceGuid
        alias = $a.Name
        dhcp = ($staticList.Count -eq 0)
        servers = $staticList
    }
}
if ($saved.Count -eq 0) { '[]' } else { $saved | ConvertTo-Json -Compress }
"#;

/// Mutates only the listed adapter GUIDs after the backup has been durably persisted on disk.
const APPLY_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$items = $env:HF_ADAPTERS_JSON | ConvertFrom-Json
if ($items -isnot [System.Array]) { $items = @($items) }
foreach ($item in $items) {
    $adapter = Get-NetAdapter | Where-Object { $_.InterfaceGuid -eq $item.guid -or $_.Name -eq $item.alias } | Select-Object -First 1
    if (-not $adapter) { continue }
    Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses @($env:HF_LISTEN, $env:HF_FALLBACK)
}
Clear-DnsClientCache
"#;

/// Restores saved DNS settings by InterfaceGuid (or alias fallback) and returns any unresolved entries as JSON.
const RESTORE_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$items = $env:HF_BACKUP_JSON | ConvertFrom-Json
if ($items -isnot [System.Array]) { $items = @($items) }
$unresolved = @()
foreach ($item in $items) {
    $adapter = Get-NetAdapter | Where-Object {
        ($item.guid -and $_.InterfaceGuid -eq $item.guid) -or $_.Name -eq $item.alias
    } | Select-Object -First 1
    if (-not $adapter) {
        $unresolved += $item
        continue
    }
    $servers = @($item.servers | Where-Object { $_ })
    if ($item.dhcp -or $servers.Count -eq 0) {
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ResetServerAddresses
    } else {
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses $servers
    }
}
Clear-DnsClientCache
if ($unresolved.Count -eq 0) { '[]' } else { $unresolved | ConvertTo-Json -Compress }
"#;

pub fn command(args: &[String]) -> Result<String, String> {
    let mut parts: Vec<&str> = args.iter().map(String::as_str).collect();
    if parts.last() == Some(&ELEVATED) {
        parts.pop();
        let code = work_elevated(&parts).map_or_else(
            |e| {
                store::log_event("warning", format!("Web Shield {} failed: {e}", parts.first().unwrap_or(&"")));
                e.raw_os_error().filter(|&c| c != 0 && c != ERROR_CANCELLED as i32).unwrap_or(ERROR_GEN_FAILURE as i32)
            },
            |_| 0,
        );
        std::process::exit(code);
    }
    match parts[..] {
        ["status"] => Ok(status()),
        ["enable"] => enable(),
        ["disable"] => disable(),
        _ => Err(USAGE.into()),
    }
}

pub fn status() -> String {
    let count = Domains::load().len();
    if is_enabled() {
        format!("Web Shield is configured on (DNS {LISTEN_IP}, fallback {FALLBACK_DNS}, {count} blocked domains).")
    } else {
        format!("Web Shield is off (URL warnings only, {count} domains loaded). Run holdfast web enable to block across browsers.")
    }
}

pub fn enable() -> Result<String, String> {
    if service::is_admin() {
        enable_now().map_err(|e| e.to_string())?;
    } else {
        println!("Windows will now ask for administrator permission.");
        elevate("enable").map_err(|e| explain(true, &e))?;
    }
    Ok(format!("Web Shield is on. Browsers now filter domains through Holdfast ({LISTEN_IP}) with Quad9 fallback."))
}

pub fn disable() -> Result<String, String> {
    if !is_enabled() {
        return Ok("Web Shield is already off.".into());
    }
    if service::is_admin() {
        disable_now().map_err(|e| e.to_string())?;
    } else {
        println!("Windows will now ask for administrator permission.");
        elevate("disable").map_err(|e| explain(false, &e))?;
    }
    Ok("Web Shield is off and your original DNS settings were restored.".into())
}

pub fn uninstall_cleanup() -> io::Result<()> {
    if !is_enabled() {
        return Ok(());
    }
    disable_now()
}

fn work_elevated(args: &[&str]) -> io::Result<()> {
    match args {
        ["enable"] => enable_now(),
        ["disable"] => disable_now(),
        _ => Err(io::Error::other(USAGE)),
    }
}

fn merge_backups(existing: Vec<AdapterBackup>, discovered: Vec<AdapterBackup>) -> Vec<AdapterBackup> {
    let mut merged = existing;
    for cand in discovered {
        let already = merged.iter().any(|e| {
            (!cand.guid.is_empty() && e.guid.eq_ignore_ascii_case(&cand.guid)) || e.alias.eq_ignore_ascii_case(&cand.alias)
        });
        if !already {
            merged.push(cand);
        }
    }
    merged
}

fn enable_now() -> io::Result<()> {
    if !service::is_admin() {
        return Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
    }
    let cfg = config_path()?;
    if let Some(parent) = cfg.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let existing = if cfg.exists() {
        let raw = std::fs::read_to_string(&cfg)?;
        let prev: ShieldState = serde_json::from_str(&raw)
            .map_err(|e| io::Error::other(format!("existing Web Shield backup is unreadable: {e}")))?;
        prev.adapters
    } else {
        Vec::new()
    };

    // Step 1: Read-only capture of active adapters.
    let cap = win::hidden(win::system32(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-Command", CAPTURE_SCRIPT])
        .env("HF_LISTEN", LISTEN_IP)
        .output()?;
    if !cap.status.success() {
        return Err(io::Error::other(String::from_utf8_lossy(&cap.stderr).trim().to_owned()));
    }
    let discovered = parse_adapter_backup(&String::from_utf8_lossy(&cap.stdout))?;
    let merged = merge_backups(existing, discovered);
    if merged.is_empty() {
        return Err(io::Error::other("no active IPv4 network adapters found"));
    }

    // Step 2: Persist and flush backup BEFORE changing any adapter DNS.
    let state = ShieldState { adapters: merged };
    let json = serde_json::to_vec_pretty(&state).map_err(io::Error::other)?;
    store::write_atomic(&cfg, &json)?;

    // Step 3: Apply Holdfast DNS; roll back on error.
    let payload = serde_json::to_string(&state.adapters).map_err(io::Error::other)?;
    let apply = win::hidden(win::system32(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-Command", APPLY_SCRIPT])
        .env("HF_ADAPTERS_JSON", payload)
        .env("HF_LISTEN", LISTEN_IP)
        .env("HF_FALLBACK", FALLBACK_DNS)
        .output()?;
    if !apply.status.success() {
        let err = String::from_utf8_lossy(&apply.stderr).trim().to_owned();
        let _ = disable_now();
        return Err(io::Error::other(err));
    }
    store::log_event("info", format!("Web Shield enabled on {} network adapter(s)", state.adapters.len()));
    Ok(())
}

fn disable_now() -> io::Result<()> {
    if !service::is_admin() {
        return Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
    }
    let cfg = config_path()?;
    if !cfg.exists() {
        return Ok(());
    }
    let text = std::fs::read_to_string(&cfg)?;
    let state: ShieldState = serde_json::from_str(&text)
        .map_err(|e| io::Error::other(format!("Web Shield backup is corrupt and was kept at {}: {e}", cfg.display())))?;
    if !state.adapters.is_empty() {
        let payload = serde_json::to_string(&state.adapters).map_err(io::Error::other)?;
        let out = win::hidden(win::system32(r"WindowsPowerShell\v1.0\powershell.exe"))
            .args(["-NoProfile", "-NonInteractive", "-Command", RESTORE_SCRIPT])
            .env("HF_BACKUP_JSON", payload)
            .output()?;
        if !out.status.success() {
            return Err(io::Error::other(String::from_utf8_lossy(&out.stderr).trim().to_owned()));
        }
        let unresolved = parse_adapter_backup(&String::from_utf8_lossy(&out.stdout))?;
        if !unresolved.is_empty() {
            let kept = serde_json::to_vec_pretty(&ShieldState { adapters: unresolved.clone() }).map_err(io::Error::other)?;
            store::write_atomic(&cfg, &kept)?;
            return Err(io::Error::other(format!(
                "{} offline adapter(s) could not be restored yet; backup kept for retry",
                unresolved.len()
            )));
        }
    }
    std::fs::remove_file(&cfg)?;
    store::log_event("info", "Web Shield disabled and original DNS settings restored");
    Ok(())
}

fn parse_adapter_backup(json: &str) -> io::Result<Vec<AdapterBackup>> {
    let trimmed = json.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(io::Error::other)
    } else {
        let one: AdapterBackup = serde_json::from_str(trimmed).map_err(io::Error::other)?;
        Ok(vec![one])
    }
}

fn explain(enabling: bool, e: &io::Error) -> String {
    let action = if enabling { "enabled" } else { "disabled" };
    match e.raw_os_error().map(|c| c as u32) {
        Some(ERROR_CANCELLED) => format!("the administrator prompt was declined, so Web Shield was not {action}"),
        Some(ERROR_ACCESS_DENIED) => "Windows refused administrator access".into(),
        Some(ERROR_GEN_FAILURE) => format!("Web Shield could not be {action}. Holdfast's activity list has the details"),
        _ => e.to_string(),
    }
}

fn elevate(action: &str) -> io::Result<()> {
    let (verb, exe, params) = (
        win::wide("runas"),
        win::wide(std::env::current_exe()?),
        win::wide(format!("web {action} {ELEVATED}")),
    );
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

/// Parses the single question domain name (QNAME) and question end offset in an RFC 1035 query packet.
/// Rejects responses, multi-question packets (`QDCOUNT != 1`), compression pointers, and invalid labels.
pub fn parse_query_name(packet: &[u8]) -> Option<(String, usize)> {
    if packet.len() < 12 {
        return None;
    }
    if packet[2] & 0x80 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount != 1 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    let mut total_len = 0usize;
    loop {
        let len = *packet.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[pos..pos + len]).ok()?;
        if !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return None;
        }
        total_len += len + usize::from(!labels.is_empty());
        if total_len > 253 {
            return None;
        }
        labels.push(label.to_ascii_lowercase());
        pos += len;
    }
    if labels.is_empty() || pos + 4 > packet.len() {
        return None;
    }
    Some((labels.join("."), pos + 4))
}

fn error_response(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut resp = query[..12].to_vec();
    let rd = query[2] & 0x01;
    resp[2] = 0x80 | rd;
    resp[3] = 0x80 | (rcode & 0x0F);
    resp[4..12].fill(0);
    Some(resp)
}

/// Builds a minimal RFC 1035 NXDOMAIN response echoing the transaction ID, RD flag, and question.
pub fn nxdomain_response(query: &[u8], question_end: usize) -> Option<Vec<u8>> {
    if query.len() < 12 || question_end > query.len() || question_end < 12 {
        return None;
    }
    let mut resp = Vec::with_capacity(question_end);
    resp.extend_from_slice(&query[..question_end]);
    let rd = query[2] & 0x01;
    resp[2] = 0x80 | rd; // QR=1, Opcode=0, AA=0, TC=0, RD=copied
    resp[3] = 0x83; // RA=1, Z=0, RCODE=3 (NXDOMAIN)
    resp[4..6].copy_from_slice(&1u16.to_be_bytes());
    resp[6..12].fill(0);
    Some(resp)
}

/// RFC 5452 validation: verifies transaction ID, QR=1 response flag, and echoed question section.
fn matches_query(query: &[u8], qend: usize, reply: &[u8]) -> bool {
    if reply.len() < 12 || reply[0..2] != query[0..2] || reply[2] & 0x80 == 0 {
        return false;
    }
    let qdcount = u16::from_be_bytes([reply[4], reply[5]]);
    if qdcount == 0 {
        return true;
    }
    qdcount == 1 && reply.len() >= qend && reply[12..qend].eq_ignore_ascii_case(&query[12..qend])
}

/// Handles one DNS UDP packet: rejects malformed/multi-question packets, returns NXDOMAIN for blocked domains,
/// or forwards validated queries to connected upstream resolvers.
pub fn handle_dns_packet<F>(
    packet: &[u8],
    domains: &Domains,
    upstreams: &[&str],
    mut on_block: F,
) -> Option<Vec<u8>>
where
    F: FnMut(&str, &str),
{
    if packet.len() < 12 || packet[2] & 0x80 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount > 1 {
        return error_response(packet, 4); // NOTIMP for multi-question queries
    }
    let Some((qname, qend)) = parse_query_name(packet) else {
        return error_response(packet, 1); // FORMERR instead of blindly forwarding unparsed packets
    };
    if let Some(matched) = domains.is_blocked(&qname) {
        on_block(&qname, matched);
        return nxdomain_response(packet, qend);
    }
    forward_dns(packet, qend, upstreams)
}

fn forward_dns(packet: &[u8], qend: usize, upstreams: &[&str]) -> Option<Vec<u8>> {
    let mut buf = [0u8; 4096];
    for upstream in upstreams {
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else { continue };
        let _ = sock.set_read_timeout(Some(Duration::from_millis(1500)));
        let _ = sock.set_write_timeout(Some(Duration::from_millis(1000)));
        // Connect locks the socket to the exact upstream IP:port.
        if sock.connect(upstream).is_err() || sock.send(packet).is_err() {
            continue;
        }
        if let Ok(n) = sock.recv(&mut buf)
            && matches_query(packet, qend, &buf[..n])
        {
            return Some(buf[..n].to_vec());
        }
    }
    None
}

/// Runs the local DNS Web Shield loop until `stop` becomes true or `should_run` returns false.
pub fn run_dns_loop(
    bind_addr: &str,
    stop: &AtomicBool,
    should_run: impl Fn() -> bool,
    current_domains: impl Fn() -> std::sync::Arc<crate::engine::Engine>,
    on_block: impl Fn(&str, &str),
) {
    let mut recent_alerts: HashMap<String, Instant> = HashMap::new();
    let mut socket: Option<UdpSocket> = None;
    let mut bind_warned = false;
    let mut buf = [0u8; 4096];

    while !stop.load(Relaxed) {
        if !should_run() {
            socket = None;
            bind_warned = false;
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }
        if socket.is_none() {
            match UdpSocket::bind(bind_addr) {
                Ok(s) => {
                    let _ = s.set_read_timeout(Some(Duration::from_millis(250)));
                    socket = Some(s);
                    bind_warned = false;
                }
                Err(e) => {
                    if !bind_warned {
                        store::log_event("warning", format!("Web Shield DNS could not bind {bind_addr}: {e}"));
                        bind_warned = true;
                    }
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                }
            }
        }
        let Some(sock) = socket.as_ref() else { continue };
        let Ok((n, peer)) = sock.recv_from(&mut buf) else { continue };
        let engine = current_domains();
        let response = handle_dns_packet(&buf[..n], &engine.domains, UPSTREAMS, |qname, matched| {
            let now = Instant::now();
            recent_alerts.retain(|_, t| now.duration_since(*t) < Duration::from_secs(60));
            if recent_alerts.insert(qname.to_string(), now).is_none() {
                on_block(qname, matched);
            }
        });
        if let Some(reply) = response {
            let _ = sock.send_to(&reply, peer);
        }
    }
}

#[cfg(test)]
fn serve_one_test_packet(sock: &UdpSocket, domains: &Domains, upstreams: &[&str]) -> Option<std::net::SocketAddr> {
    let mut buf = [0u8; 512];
    let (n, peer) = sock.recv_from(&mut buf).ok()?;
    let reply = handle_dns_packet(&buf[..n], domains, upstreams, |_, _| {})?;
    sock.send_to(&reply, peer).ok()?;
    Some(peer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_query(id: u16, domain: &str) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
        for label in domain.split('.') {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        pkt
    }

    #[test]
    fn checks_url_hosts_only() {
        let list = Domains::parse("# comment\nBad.Example\n").unwrap();
        assert_eq!(list.find("https://safe.test/a 'HTTP://user@Sub.bad.example.:8080/x'"), Some("bad.example"));
        assert_eq!(list.is_blocked("sub.bad.example."), Some("bad.example"));
        assert_eq!(list.is_blocked("notbad.example"), None);
        for clean in ["https://notbad.example", "https://bad.example.safe.test", "https://bad.example@safe.test", "bad.example"] {
            assert_eq!(list.find(clean), None);
        }
        assert!(Domains::parse("# empty").is_err());
        assert!(Domains::parse("<html>error</html>").is_err());
    }

    #[test]
    fn parses_dns_queries_and_rejects_malformed_or_multi_question_packets() {
        let q = build_query(0x1234, "Sub.Bad.Example");
        let (name, end) = parse_query_name(&q).unwrap();
        assert_eq!(name, "sub.bad.example");
        assert_eq!(end, q.len());

        let resp = nxdomain_response(&q, end).unwrap();
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(resp[2], 0x81);
        assert_eq!(resp[3], 0x83);
        assert!(matches_query(&q, end, &resp));
        // Wrong TXID fails RFC 5452 match.
        let mut wrong_tx = resp.clone();
        wrong_tx[0] ^= 0xFF;
        assert!(!matches_query(&q, end, &wrong_tx));

        assert!(parse_query_name(&q[..10]).is_none());
        assert!(parse_query_name(&resp).is_none());
        let mut ptr_pkt = q.clone();
        ptr_pkt[12] = 0xC0;
        assert!(parse_query_name(&ptr_pkt).is_none());
        // Multi-question packet gets NOTIMP (4) instead of forwarding.
        let mut multi = q.clone();
        multi[5] = 2;
        let domains = Domains::parse("bad.example\n").unwrap();
        let multi_resp = handle_dns_packet(&multi, &domains, &[], |_, _| {}).unwrap();
        assert_eq!(multi_resp[3] & 0x0F, 4);
        // Malformed query gets FORMERR (1) instead of forwarding.
        let form_resp = handle_dns_packet(&ptr_pkt, &domains, &[], |_, _| {}).unwrap();
        assert_eq!(form_resp[3] & 0x0F, 1);
    }

    #[test]
    fn dns_shield_blocks_bad_domains_and_forwards_clean_ones() {
        let domains = Domains::parse("malware.invalid\n").unwrap();
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap().to_string();
        let upstream_hits = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_clone = upstream_hits.clone();
        let up_thread = std::thread::spawn(move || {
            let _ = upstream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = upstream.recv_from(&mut buf) {
                hits_clone.fetch_add(1, Relaxed);
                let mut reply = buf[..n].to_vec();
                reply[2] |= 0x80;
                let _ = upstream.send_to(&reply, peer);
            }
        });

        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_addr = server.local_addr().unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let _ = client.set_read_timeout(Some(Duration::from_secs(2)));

        let blocked_q = build_query(0xABCD, "drop.malware.invalid");
        client.send_to(&blocked_q, server_addr).unwrap();
        serve_one_test_packet(&server, &domains, &[upstream_addr.as_str()]).unwrap();
        let mut out = [0u8; 512];
        let (n, _) = client.recv_from(&mut out).unwrap();
        assert_eq!(&out[0..2], &[0xAB, 0xCD]);
        assert_eq!(out[3] & 0x0F, 3, "blocked domain must get NXDOMAIN");
        assert_eq!(upstream_hits.load(Relaxed), 0);
        assert!(n >= 12);

        let clean_q = build_query(0x5678, "safe.example");
        client.send_to(&clean_q, server_addr).unwrap();
        serve_one_test_packet(&server, &domains, &[upstream_addr.as_str()]).unwrap();
        let (n, _) = client.recv_from(&mut out).unwrap();
        assert_eq!(&out[0..2], &[0x56, 0x78]);
        assert_eq!(out[3] & 0x0F, 0);
        assert_eq!(upstream_hits.load(Relaxed), 1);
        assert!(n >= 12);
        up_thread.join().unwrap();
    }

    #[test]
    fn merges_and_parses_adapter_backups_preserving_originals() {
        let orig = vec![AdapterBackup { guid: "{1}".into(), alias: "Wi-Fi".into(), dhcp: true, servers: vec![] }];
        let next = vec![
            AdapterBackup { guid: "{1}".into(), alias: "Wi-Fi Renamed".into(), dhcp: false, servers: vec!["9.9.9.9".into()] },
            AdapterBackup { guid: "{2}".into(), alias: "Ethernet".into(), dhcp: false, servers: vec!["192.168.1.1".into()] },
        ];
        let merged = merge_backups(orig, next);
        assert_eq!(merged.len(), 2);
        assert!(merged[0].dhcp, "original DHCP flag for GUID {{1}} must be preserved");
        assert_eq!(merged[1].guid, "{2}");
    }
}
