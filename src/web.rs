//! Offline web warnings for URLs and a system-wide local DNS Web Shield on 127.0.0.53:53.
//! Captures and persists adapter DNS backups (keyed by InterfaceGuid + DHCP mode) BEFORE any adapter mutation,
//! validates upstream DNS replies per RFC 5452, and restores exact original DNS on disable or uninstall.
use crate::{service, store, win};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, ERROR_CANCELLED, ERROR_GEN_FAILURE};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};

pub const LISTEN_IP: &str = "127.0.0.53";
pub const LISTEN_ADDR: &str = "127.0.0.53:53";
const FALLBACK_DNS: &str = "9.9.9.9";
const UPSTREAMS: &[&str] = &["9.9.9.9:53", "1.1.1.1:53"];
/// Lookups waiting on the internet at once. Beyond the second number they are refused, so a flood cannot pile up.
const FORWARDERS: usize = 32;
const MAX_IN_FLIGHT: usize = 64;
/// Only Holdfast answers this name without an error. Real resolvers must say that nothing under .invalid exists.
const PROBE_NAME: &str = "holdfast-probe.invalid";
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

pub use holdfast_core::Domains;

pub fn load_domains() -> Domains {
    std::fs::read_to_string(path()).map_err(|e| e.to_string()).and_then(|s| Domains::parse(&s)).unwrap_or_else(|e| {
        store::log_event("warning", format!("Web warnings off: {e}"));
        Domains::default()
    })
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
    $key = Get-Item -Path $regPath -ErrorAction Stop
    $staticNs = $key.GetValue('NameServer', $null)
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
    $adapter = if ($item.guid) {
        Get-NetAdapter | Where-Object { $_.InterfaceGuid -eq $item.guid } | Select-Object -First 1
    } else {
        Get-NetAdapter | Where-Object { $_.Name -eq $item.alias } | Select-Object -First 1
    }
    if (-not $adapter) { continue }
    Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses @($env:HF_LISTEN, $env:HF_FALLBACK)
}
Clear-DnsClientCache
"#;

/// Restores saved DNS settings by InterfaceGuid exclusively (or alias fallback only for legacy GUID-less entries).
const RESTORE_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$items = $env:HF_BACKUP_JSON | ConvertFrom-Json
if ($items -isnot [System.Array]) { $items = @($items) }
$unresolved = @()
foreach ($item in $items) {
    $adapter = if ($item.guid) {
        Get-NetAdapter | Where-Object { $_.InterfaceGuid -eq $item.guid } | Select-Object -First 1
    } else {
        Get-NetAdapter | Where-Object { $_.Name -eq $item.alias } | Select-Object -First 1
    }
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Health {
    /// System-wide Web Shield is not configured on network adapters.
    Disabled,
    /// Configured and Holdfast's DNS listener answers with a non-empty domain list.
    Active,
    /// Holdfast answers, but has no domains to block.
    NoDomains,
    /// Configured, but Holdfast's DNS listener is not answering.
    Down,
}

/// Asks the listener itself. The service has its own domain list, which other accounts cannot read.
fn probe(addr: &str) -> Health {
    let ask = || {
        let query = build_query(0x4846, PROBE_NAME);
        let sock = UdpSocket::bind("127.0.0.1:0").ok()?;
        sock.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
        sock.connect(addr).ok()?;
        sock.send(&query).ok()?;
        let mut buf = [0u8; 512];
        let n = sock.recv(&mut buf).ok()?;
        matches_query(&query, query.len(), &buf[..n]).then_some(buf[3] & 0x0F)
    };
    match ask() {
        Some(0) => Health::Active,
        Some(REFUSED) => Health::NoDomains,
        _ => Health::Down,
    }
}

/// Complete Web Shield health: `Disabled` when off, otherwise the live probe result.
pub fn health() -> Health {
    if !is_enabled() {
        return Health::Disabled;
    }
    probe(LISTEN_ADDR)
}

pub fn status_with_health() -> (Health, String) {
    let h = health();
    let text = match h {
        Health::Disabled => {
            let count = load_domains().len();
            format!("Web Shield is off (URL warnings only, {count} domains loaded). Run holdfast web enable to block across browsers.")
        }
        _ => describe(h),
    };
    (h, text)
}

pub fn status() -> String {
    status_with_health().1
}

/// Says how a shield in this health state is really doing.
fn describe(health: Health) -> String {
    match health {
        Health::Disabled => "Web Shield is off.".into(),
        Health::Active => format!("Web Shield is active: blocking listed domains on {LISTEN_IP}, with {FALLBACK_DNS} as fallback."),
        Health::NoDomains => format!(
            "Web Shield is degraded: it answers on {LISTEN_IP}, but its domain list is empty, so nothing is blocked until protection downloads one."
        ),
        Health::Down => format!(
            "Web Shield is degraded: it is configured, but nothing answers on {LISTEN_IP}, so sites load unfiltered through {FALLBACK_DNS}. Check that protection is on."
        ),
    }
}

pub fn enable() -> Result<String, String> {
    if service::is_admin() {
        enable_now().map_err(|e| e.to_string())?;
    } else {
        println!("Windows will now ask for administrator permission.");
        elevate("enable").map_err(|e| explain(true, &e))?;
    }
    // Running protection picks the change up within a second or two.
    for _ in 0..15 {
        if probe(LISTEN_ADDR) != Health::Down {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    Ok(status())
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
            if !cand.guid.is_empty() && !e.guid.is_empty() {
                e.guid.eq_ignore_ascii_case(&cand.guid)
            } else {
                e.guid.is_empty() && cand.guid.is_empty() && e.alias.eq_ignore_ascii_case(&cand.alias)
            }
        });
        if !already {
            merged.push(cand);
        }
    }
    merged
}

/// The backup shows how the internal network is set up, so only SYSTEM and administrators may read it. Encrypting it for
/// one account would be wrong here: one administrator may turn the shield on and another, or an uninstall, turn it off.
fn save_state(cfg: &Path, state: &ShieldState) -> io::Result<()> {
    store::write_atomic_admin_only(cfg, &serde_json::to_vec_pretty(state).map_err(io::Error::other)?)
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
    save_state(&cfg, &state)?;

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
            let count = unresolved.len();
            save_state(&cfg, &ShieldState { adapters: unresolved })?;
            return Err(io::Error::other(format!("{count} offline adapter(s) could not be restored yet; backup kept for retry")));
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

const SERVFAIL: u8 = 2;
const REFUSED: u8 = 5;

/// A plain question for the IPv4 address of `domain`.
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

/// RFC 5452 validation: verifies transaction ID, QR=1 response flag, matching opcode, and exact question match
/// (case-insensitive QNAME, exact binary QTYPE and QCLASS).
fn matches_query(query: &[u8], qend: usize, reply: &[u8]) -> bool {
    if reply.len() < 12 || qend < 16 || query.len() < qend {
        return false;
    }
    if reply[0..2] != query[0..2] || reply[2] & 0x80 == 0 || (reply[2] & 0x78) != (query[2] & 0x78) {
        return false;
    }
    let qdcount = u16::from_be_bytes([reply[4], reply[5]]);
    let rcode = reply[3] & 0x0F;
    if qdcount == 0 {
        return matches!(rcode, 1 | 4); // FORMERR or NOTIMP may omit question
    }
    if qdcount != 1 || reply.len() < qend {
        return false;
    }
    let qname_end = qend - 4;
    reply[12..qname_end].eq_ignore_ascii_case(&query[12..qname_end]) && reply[qname_end..qend] == query[qname_end..qend]
}

/// Handles one DNS UDP packet: rejects malformed/multi-question packets, returns NXDOMAIN for blocked domains,
/// answers the health probe, and hands validated queries (with their question end) to `forward`.
pub fn handle_dns_packet(
    packet: &[u8],
    domains: &Domains,
    forward: impl FnOnce(&[u8], usize) -> Option<Vec<u8>>,
    mut on_block: impl FnMut(&str, &str),
) -> Option<Vec<u8>> {
    if packet.len() < 12 || packet[2] & 0x80 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount > 1 {
        return error_response(packet, 1); // FORMERR per RFC 9619 §4 for multi-question standard queries
    }
    let Some((qname, qend)) = parse_query_name(packet) else {
        return error_response(packet, 1); // FORMERR instead of blindly forwarding unparsed packets
    };
    if qname == PROBE_NAME {
        let mut resp = nxdomain_response(packet, qend)?;
        resp[3] = 0x80 | if domains.is_empty() { REFUSED } else { 0 };
        return Some(resp);
    }
    if let Some(matched) = domains.is_blocked(&qname) {
        on_block(&qname, matched);
        return nxdomain_response(packet, qend);
    }
    forward(packet, qend)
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

/// The listening socket and the threads that wait for upstream resolvers, so that a slow one never holds up the rest.
struct Listener {
    sock: Arc<UdpSocket>,
    pool: rayon::ThreadPool,
    in_flight: Arc<AtomicUsize>,
}

impl Listener {
    fn bind(addr: &str) -> io::Result<Self> {
        let sock = UdpSocket::bind(addr)?;
        sock.set_read_timeout(Some(Duration::from_millis(250)))?;
        let pool = rayon::ThreadPoolBuilder::new().num_threads(FORWARDERS).build().map_err(io::Error::other)?;
        Ok(Self { sock: Arc::new(sock), pool, in_flight: Arc::default() })
    }

    /// Answers right away, except for lookups that go upstream. Those are answered later from the pool.
    fn answer(&self, packet: &[u8], peer: SocketAddr, domains: &Domains, upstreams: &'static [&'static str], mut on_block: impl FnMut(&str, &str)) {
        let mut blocked = None;
        let forward = |packet: &[u8], qend| {
            // Only this thread adds, so the limit cannot be overshot.
            if self.in_flight.load(Relaxed) >= MAX_IN_FLIGHT {
                return error_response(packet, SERVFAIL);
            }
            self.in_flight.fetch_add(1, Relaxed);
            // Weak, so that waiting lookups do not keep the port taken after the shield is turned off.
            let (packet, sock, in_flight) = (packet.to_vec(), Arc::downgrade(&self.sock), self.in_flight.clone());
            self.pool.spawn(move || {
                let reply = forward_dns(&packet, qend, upstreams);
                in_flight.fetch_sub(1, Relaxed);
                if let (Some(reply), Some(sock)) = (reply, sock.upgrade()) {
                    let _ = sock.send_to(&reply, peer);
                }
            });
            None
        };
        let reply = handle_dns_packet(packet, domains, forward, |qname, matched| {
            blocked = Some((qname.to_string(), matched.to_string()));
        });
        if let Some(reply) = reply {
            let _ = self.sock.send_to(&reply, peer);
        }
        // Reported after the reply, because showing a notification takes time.
        if let Some((qname, matched)) = blocked {
            on_block(&qname, &matched);
        }
    }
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
    let mut listener: Option<Listener> = None;
    let mut bind_warned = false;
    let mut buf = [0u8; 4096];

    // An older version left its backup readable for everyone. The service can close it.
    if service::is_admin()
        && let Ok(cfg) = config_path()
        && cfg.exists()
        && let Err(e) = store::restrict_to_admins(&cfg)
    {
        store::log_event("warning", format!("The Web Shield backup is still readable for other users: {e}"));
    }

    while !stop.load(Relaxed) {
        if !should_run() {
            listener = None;
            bind_warned = false;
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }
        if listener.is_none() {
            match Listener::bind(bind_addr) {
                Ok(l) => {
                    listener = Some(l);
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
        let Some(live) = listener.as_ref() else { continue };
        let Ok((n, peer)) = live.sock.recv_from(&mut buf) else { continue };
        let engine = current_domains();
        live.answer(&buf[..n], peer, &engine.domains, UPSTREAMS, |qname, matched| {
            let now = Instant::now();
            recent_alerts.retain(|_, t| now.duration_since(*t) < Duration::from_secs(60));
            if recent_alerts.insert(qname.to_string(), now).is_none() {
                on_block(qname, matched);
            }
        });
    }
}

#[cfg(test)]
fn serve_one_test_packet(sock: &UdpSocket, domains: &Domains, upstreams: &[&str]) -> Option<std::net::SocketAddr> {
    let mut buf = [0u8; 512];
    let (n, peer) = sock.recv_from(&mut buf).ok()?;
    let reply = handle_dns_packet(&buf[..n], domains, |packet, qend| forward_dns(packet, qend, upstreams), |_, _| {})?;
    sock.send_to(&reply, peer).ok()?;
    Some(peer)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // Multi-question packet gets FORMERR (1) per RFC 9619 §4 instead of forwarding.
        let mut multi = q.clone();
        multi[5] = 2;
        let domains = Domains::parse("bad.example\n").unwrap();
        let multi_resp = handle_dns_packet(&multi, &domains, |_, _| None, |_, _| {}).unwrap();
        assert_eq!(multi_resp[3] & 0x0F, 1);
        // Malformed query gets FORMERR (1) instead of forwarding.
        let form_resp = handle_dns_packet(&ptr_pkt, &domains, |_, _| None, |_, _| {}).unwrap();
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

    #[test]
    fn only_administrators_can_read_the_dns_backup() {
        if service::is_admin() {
            return; // Administrators may read it.
        }
        let dir = std::env::temp_dir().join(format!("holdfast-dns-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (cfg, older) = (dir.join("web-shield.json"), dir.join("older.json"));
        let adapter = AdapterBackup { guid: "{1}".into(), alias: "LAN".into(), dhcp: false, servers: vec!["10.0.0.1".into()] };
        std::fs::write(&cfg, "readable").unwrap();
        save_state(&cfg, &ShieldState { adapters: vec![adapter] }).unwrap();
        std::fs::write(&older, "readable").unwrap();
        store::restrict_to_admins(&older).unwrap();
        let read = [&cfg, &older].map(|p| std::fs::read(p).map_err(|e| e.kind()));
        let seen = cfg.exists();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(read, [const { Err(io::ErrorKind::PermissionDenied) }; 2]);
        assert!(seen, "a normal user can still tell whether the shield is on");
    }

    /// An upstream that takes questions and never answers.
    fn stalled_upstream() -> (UdpSocket, &'static [&'static str]) {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let addr: &'static str = sock.local_addr().unwrap().to_string().leak();
        (sock, vec![addr].leak())
    }

    fn client() -> (UdpSocket, SocketAddr) {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let addr = sock.local_addr().unwrap();
        (sock, addr)
    }

    #[test]
    fn a_stalled_upstream_does_not_delay_blocked_domains() {
        let domains = Domains::parse("malware.invalid\n").unwrap();
        let (upstream, upstreams) = stalled_upstream();
        let listener = Listener::bind("127.0.0.1:0").unwrap();
        let (client, peer) = client();
        let mut buf = [0u8; 512];

        let began = Instant::now();
        for id in 0..8 {
            listener.answer(&build_query(id, "safe.example"), peer, &domains, upstreams, |_, _| {});
        }
        listener.answer(&build_query(0xABCD, "drop.malware.invalid"), peer, &domains, upstreams, |_, _| {});
        let (n, _) = client.recv_from(&mut buf).unwrap();
        // One upstream wait is 1.5 seconds.
        assert!(began.elapsed() < Duration::from_secs(1), "took {:?}", began.elapsed());
        assert_eq!((&buf[..2], buf[3] & 0x0F), (&[0xAB, 0xCD][..], 3));
        assert!(n >= 12);
        // Every lookup reached the upstream while the others were still waiting.
        for _ in 0..8 {
            upstream.recv_from(&mut buf).unwrap();
        }
        assert!(began.elapsed() < Duration::from_millis(1400), "took {:?}", began.elapsed());
    }

    #[test]
    fn a_flood_is_refused_once_the_limit_is_reached() {
        let domains = Domains::parse("malware.invalid\n").unwrap();
        let (_upstream, upstreams) = stalled_upstream();
        let listener = Listener::bind("127.0.0.1:0").unwrap();
        let (client, peer) = client();
        for id in 0..=MAX_IN_FLIGHT as u16 {
            listener.answer(&build_query(id, "safe.example"), peer, &domains, upstreams, |_, _| {});
        }
        assert_eq!(listener.in_flight.load(Relaxed), MAX_IN_FLIGHT);
        let mut buf = [0u8; 512];
        client.recv_from(&mut buf).unwrap();
        assert_eq!(u16::from_be_bytes([buf[0], buf[1]]), MAX_IN_FLIGHT as u16);
        assert_eq!(buf[3] & 0x0F, SERVFAIL);
    }

    #[test]
    fn forwarded_answers_come_back_from_the_pool() {
        let domains = Domains::parse("malware.invalid\n").unwrap();
        let (upstream, upstreams) = stalled_upstream();
        let listener = Listener::bind("127.0.0.1:0").unwrap();
        let (client, peer) = client();
        listener.answer(&build_query(7, "safe.example"), peer, &domains, upstreams, |_, _| {});
        let mut buf = [0u8; 512];
        let (n, from) = upstream.recv_from(&mut buf).unwrap();
        buf[2] |= 0x80;
        upstream.send_to(&buf[..n], from).unwrap();
        let (n, from) = client.recv_from(&mut buf).unwrap();
        assert_eq!(from, listener.sock.local_addr().unwrap());
        assert!(matches_query(&build_query(7, "safe.example"), n, &buf[..n]));
        assert_eq!(listener.in_flight.load(Relaxed), 0);
    }

    #[test]
    fn the_probe_tells_a_working_shield_from_an_empty_dead_or_foreign_one() {
        // Answers one question the way `reply` says, and returns what the probe makes of it.
        let probed = |reply: fn(&[u8]) -> Option<Vec<u8>>| {
            let server = UdpSocket::bind("127.0.0.1:0").unwrap();
            let addr = server.local_addr().unwrap().to_string();
            let thread = std::thread::spawn(move || {
                let mut buf = [0u8; 512];
                let (n, peer) = server.recv_from(&mut buf).unwrap();
                if let Some(reply) = reply(&buf[..n]) {
                    server.send_to(&reply, peer).unwrap();
                }
            });
            let health = probe(&addr);
            thread.join().unwrap();
            health
        };
        assert_eq!(probed(|q| handle_dns_packet(q, &Domains::parse("a.invalid").unwrap(), |_, _| None, |_, _| {})), Health::Active);
        assert_eq!(probed(|q| handle_dns_packet(q, &Domains::default(), |_, _| None, |_, _| {})), Health::NoDomains);
        assert_eq!(probed(|q| nxdomain_response(q, q.len())), Health::Down, "another DNS server");
        assert_eq!(probed(|_| None), Health::Down, "silence");
        let closed = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
        assert_eq!(probe(&closed), Health::Down, "nothing there");
    }

    #[test]
    fn status_never_calls_a_configured_but_dead_shield_active() {
        assert!(describe(Health::Active).contains("active"));
        for health in [Health::NoDomains, Health::Down] {
            assert!(describe(health).contains("degraded") && !describe(health).contains("active"));
        }
        assert!(describe(Health::Disabled).contains("off") && !describe(Health::Disabled).contains("active"));
    }

    #[test]
    fn empty_domain_listener_is_not_active_health() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap().to_string();
        let thread = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, peer) = server.recv_from(&mut buf).unwrap();
            let reply = handle_dns_packet(&buf[..n], &Domains::default(), |_, _| None, |_, _| {}).unwrap();
            server.send_to(&reply, peer).unwrap();
        });
        let h = probe(&addr);
        thread.join().unwrap();
        assert_eq!(h, Health::NoDomains);
        assert_ne!(h, Health::Active);
    }
}
