//! The app window. Slow work runs on threads and hands results back through `Shared`.
use crate::engine::{Engine, Finding, Level};
use crate::scan::Progress;
use crate::{amsi, clam, driver, engine, firewall, guard, notifications, optimize, privacy, quarantine, release, rollback, scan, service, store, update, vault, vpn, web, win};
use eframe::egui::{self, Align, Color32, CornerRadius, Layout, Margin, RichText, Stroke, Ui};
use std::collections::HashSet;
use std::ffi::c_void;
use std::io;
use std::path::PathBuf;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering, compiler_fence};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const PAPER: Color32 = Color32::from_rgb(244, 241, 234);
const CARD: Color32 = Color32::from_rgb(253, 252, 249);
const LINE: Color32 = Color32::from_rgb(217, 211, 199);
const INK: Color32 = Color32::from_rgb(33, 37, 41);
const SOFT: Color32 = Color32::from_rgb(92, 94, 92);
const SAFE: Color32 = Color32::from_rgb(28, 98, 84);
const ALERT: Color32 = Color32::from_rgb(168, 50, 38);
const WARN: Color32 = Color32::from_rgb(138, 86, 8);

const DASHBOARD_RECENT_EVENTS: usize = 5;
const CLIPBOARD_SECRET_TTL: Duration = Duration::from_secs(30);
const CF_UNICODETEXT: u32 = 13;
const GMEM_MOVEABLE: u32 = 0x0002;
const EXCLUDE_MONITOR_FORMAT: &str = "ExcludeClipboardContentFromMonitorProcessing";
const CAN_INCLUDE_HISTORY_FORMAT: &str = "CanIncludeInClipboardHistory";
const CAN_UPLOAD_CLOUD_FORMAT: &str = "CanUploadToCloudClipboard";
const SERVICE_QUARANTINE_HINT: &str = "The Windows service keeps its own SYSTEM quarantine separately, even after the service is stopped or removed. \
In an administrator terminal, run `holdfast quarantine --service` to list it and `holdfast restore --service <id>` (or `--all`) to restore.";

#[link(name = "user32")]
unsafe extern "system" {
    fn OpenClipboard(hwnd_new_owner: *mut c_void) -> i32;
    fn CloseClipboard() -> i32;
    fn EmptyClipboard() -> i32;
    fn SetClipboardData(format: u32, mem: *mut c_void) -> *mut c_void;
    fn RegisterClipboardFormatW(format_name: *const u16) -> u32;
    fn GetClipboardSequenceNumber() -> u32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
    fn GlobalLock(mem: *mut c_void) -> *mut c_void;
    fn GlobalUnlock(mem: *mut c_void) -> i32;
    fn GlobalFree(mem: *mut c_void) -> *mut c_void;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MessageLevel {
    Success,
    Warning,
    Error,
}

impl MessageLevel {
    fn color(self) -> Color32 {
        match self {
            Self::Success => SAFE,
            Self::Warning => WARN,
            Self::Error => ALERT,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PillState {
    Checking,
    Active,
    Installed,
    Configured,
    Degraded,
    Unavailable,
}

impl PillState {
    fn style(self) -> (Color32, Color32, &'static str) {
        match self {
            Self::Checking => (SOFT, LINE, "Checking..."),
            Self::Active => (SAFE, SAFE, "Active"),
            Self::Installed => (INK, LINE, "Installed"),
            Self::Configured => (INK, LINE, "Configured"),
            Self::Degraded => (WARN, WARN, "Degraded"),
            Self::Unavailable => (SOFT, LINE, "Unavailable"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ShieldPill {
    label: &'static str,
    state: PillState,
    detail: &'static str,
}

trait ClipboardBackend: Send + Sync + 'static {
    /// Writes `secret` with Windows clipboard privacy/history-exclusion formats and returns the new sequence number.
    fn write_private_secret(&self, secret: &str) -> io::Result<u32>;
    /// Clears the clipboard only if its sequence number still equals `expected_seq`.
    fn clear_if_unchanged(&self, expected_seq: u32) -> io::Result<bool>;
}

struct WinClipboard;

fn register_privacy_formats() -> io::Result<(u32, u32, u32)> {
    let reg = |name: &str| -> io::Result<u32> {
        let wide = win::wide(name);
        // SAFETY: `wide` is null-terminated and outlives the call.
        let id = unsafe { RegisterClipboardFormatW(wide.as_ptr()) };
        if id == 0 { Err(io::Error::last_os_error()) } else { Ok(id) }
    };
    Ok((
        reg(EXCLUDE_MONITOR_FORMAT)?,
        reg(CAN_INCLUDE_HISTORY_FORMAT)?,
        reg(CAN_UPLOAD_CLOUD_FORMAT)?,
    ))
}

fn open_clipboard_retry() -> io::Result<()> {
    for attempt in 0..10 {
        // SAFETY: null owner window is valid for transient clipboard writes and clears.
        if unsafe { OpenClipboard(null_mut()) } != 0 {
            return Ok(());
        }
        if attempt < 9 {
            std::thread::sleep(Duration::from_millis(15));
        }
    }
    Err(io::Error::last_os_error())
}

/// Allocates moveable global memory, copies `bytes` into it, and hands ownership to the Windows clipboard.
/// Wipes and frees the allocation on any failure before Windows takes ownership.
fn set_clipboard_bytes(format: u32, bytes: &[u8]) -> io::Result<()> {
    // SAFETY: allocation size matches `bytes.len()`; memory is locked only for copy/wipe and freed if Windows rejects it.
    unsafe {
        let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
        if hmem.is_null() {
            return Err(io::Error::last_os_error());
        }
        let ptr = GlobalLock(hmem);
        if ptr.is_null() {
            let err = io::Error::last_os_error();
            GlobalFree(hmem);
            return Err(err);
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.cast::<u8>(), bytes.len());
        GlobalUnlock(hmem);
        if SetClipboardData(format, hmem).is_null() {
            let err = io::Error::last_os_error();
            let wipe = GlobalLock(hmem);
            if !wipe.is_null() {
                for i in 0..bytes.len() {
                    std::ptr::write_volatile(wipe.cast::<u8>().add(i), 0);
                }
                compiler_fence(Ordering::SeqCst);
                GlobalUnlock(hmem);
            }
            GlobalFree(hmem);
            return Err(err);
        }
        Ok(())
    }
}

fn wipe_bytes(buf: &mut Vec<u8>) {
    for b in buf.iter_mut() {
        // SAFETY: `b` points to valid initialized memory inside `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    compiler_fence(Ordering::SeqCst);
    buf.clear();
}

/// Builds the exact set of clipboard entries written in one transaction for a password secret:
/// UTF-16LE `CF_UNICODETEXT` plus the Windows clipboard history/monitor/cloud exclusion formats.
fn build_private_clipboard_entries(secret: &str, exclude_fmt: u32, history_fmt: u32, cloud_fmt: u32) -> Vec<(u32, Vec<u8>)> {
    let mut utf16_bytes = Vec::with_capacity((secret.len() + 1) * 2);
    for unit in secret.encode_utf16().chain([0u16]) {
        utf16_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    vec![
        (CF_UNICODETEXT, utf16_bytes),
        (exclude_fmt, 1u32.to_le_bytes().to_vec()),
        (history_fmt, 0u32.to_le_bytes().to_vec()),
        (cloud_fmt, 0u32.to_le_bytes().to_vec()),
    ]
}

impl ClipboardBackend for WinClipboard {
    fn write_private_secret(&self, secret: &str) -> io::Result<u32> {
        let (exclude_fmt, history_fmt, cloud_fmt) = register_privacy_formats()?;
        let mut entries = build_private_clipboard_entries(secret, exclude_fmt, history_fmt, cloud_fmt);
        open_clipboard_retry()?;
        let write_result = (|| -> io::Result<()> {
            // SAFETY: clipboard is currently open by this thread.
            if unsafe { EmptyClipboard() } == 0 {
                return Err(io::Error::last_os_error());
            }
            for (format, bytes) in &entries {
                set_clipboard_bytes(*format, bytes)?;
            }
            Ok(())
        })();
        for (_, bytes) in &mut entries {
            wipe_bytes(bytes);
        }
        if write_result.is_err() {
            // Never leave plaintext on the clipboard without its privacy exclusion formats.
            // SAFETY: clipboard is open by this thread.
            unsafe { EmptyClipboard() };
        }
        // SAFETY: matches `open_clipboard_retry` above.
        unsafe { CloseClipboard() };
        write_result?;
        // SAFETY: read-only query of the current clipboard sequence counter.
        Ok(unsafe { GetClipboardSequenceNumber() })
    }

    fn clear_if_unchanged(&self, expected_seq: u32) -> io::Result<bool> {
        // SAFETY: read-only sequence check avoids opening the clipboard when it already changed.
        if unsafe { GetClipboardSequenceNumber() } != expected_seq {
            return Ok(false);
        }
        open_clipboard_retry()?;
        unsafe {
            let same = GetClipboardSequenceNumber() == expected_seq;
            let res = if same {
                if EmptyClipboard() == 0 { Err(io::Error::last_os_error()) } else { Ok(true) }
            } else {
                Ok(false)
            };
            CloseClipboard();
            res
        }
    }
}

struct ActiveClipboardSecret {
    seq: u32,
    cancel: mpsc::Sender<()>,
}

#[derive(Default)]
struct SecretClipboard {
    active: Arc<Mutex<Option<ActiveClipboardSecret>>>,
}

impl SecretClipboard {
    fn copy_secret(&self, secret: &str) -> io::Result<u32> {
        self.copy_secret_with(Arc::new(WinClipboard), secret, CLIPBOARD_SECRET_TTL)
    }

    fn copy_secret_with(
        &self,
        backend: Arc<dyn ClipboardBackend>,
        secret: &str,
        ttl: Duration,
    ) -> io::Result<u32> {
        // Cancel any previous expiry timer first without clearing, since we are about to replace the secret.
        if let Some(prev) = self.active.lock().unwrap_or_else(|e| e.into_inner()).take() {
            drop(prev.cancel);
        }
        let seq = backend.write_private_secret(secret)?;
        let (tx, rx) = mpsc::channel::<()>();
        *self.active.lock().unwrap_or_else(|e| e.into_inner()) = Some(ActiveClipboardSecret { seq, cancel: tx });
        let active = self.active.clone();
        std::thread::spawn(move || {
            if matches!(rx.recv_timeout(ttl), Err(RecvTimeoutError::Timeout)) {
                let _ = backend.clear_if_unchanged(seq);
                let mut guard = active.lock().unwrap_or_else(|e| e.into_inner());
                if guard.as_ref().is_some_and(|a| a.seq == seq) {
                    *guard = None;
                }
            }
        });
        Ok(seq)
    }

    fn clear_now(&self) {
        self.clear_now_with(&WinClipboard);
    }

    fn clear_now_with(&self, backend: &dyn ClipboardBackend) {
        if let Some(active) = self.active.lock().unwrap_or_else(|e| e.into_inner()).take() {
            drop(active.cancel);
            let _ = backend.clear_if_unchanged(active.seq);
        }
    }
}

#[derive(PartialEq, Clone, Copy)]
enum Page {
    Home,
    Dashboard,
    Shields,
    Vpn,
    Vault,
    Optimize,
    Privacy,
    Quarantine,
    Activity,
}

#[derive(PartialEq, Clone, Copy, Debug)]
enum VaultViewState {
    Checking,
    Create,
    Locked,
    Unlocked,
}

#[derive(PartialEq, Clone, Copy)]
enum ActivityFilter {
    All,
    Blocked,
    Warning,
    Info,
}

struct Scan {
    title: &'static str,
    progress: Progress,
    result: OnceLock<scan::Summary>,
}

struct ZeroString(String);

impl Drop for ZeroString {
    fn drop(&mut self) {
        wipe_str(&mut self.0);
    }
}

struct UnlockedVault {
    master: ZeroString,
    data: vault::VaultData,
}

#[derive(Default)]
struct VaultSlot {
    generation: u64,
    unlocked: Option<UnlockedVault>,
}

struct TaskGuard(Arc<Shared>);

impl Drop for TaskGuard {
    fn drop(&mut self) {
        *self.0.task.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.0.status_generation.fetch_add(1, Ordering::AcqRel);
        self.0.refresh_dirty.store(true, Ordering::Release);
    }
}

struct RefreshGuard(Arc<Shared>);

impl Drop for RefreshGuard {
    fn drop(&mut self) {
        self.0.refresh_in_flight.store(false, Ordering::Release);
    }
}

#[derive(Clone, Default)]
struct StatusSnapshot {
    generation: u64,
    protected: bool,
    service_installed: bool,
    service_running: bool,
    amsi_installed: bool,
    amsi_status: String,
    driver_installed: bool,
    driver_status: String,
    web_enabled: bool,
    web_health: Option<web::Health>,
    domain_count: usize,
    domain_stamp: Option<(u64, std::time::SystemTime)>,
    vpn: vpn::VpnView,
    vault_exists: bool,
    rules: bool,
    rules_modified: Option<std::time::SystemTime>,
    clam: bool,
    items: Vec<quarantine::Item>,
    quarantine_unreadable: usize,
    quarantine_error: Option<String>,
    events: Vec<store::Event>,
    startup: Option<Result<StartupSnapshot, String>>,
}

fn collect_startup() -> Result<StartupSnapshot, String> {
    Ok((optimize::list_startup()?, optimize::list_disabled_startup()?))
}

fn collect_status(prev_stamp: Option<(u64, std::time::SystemTime)>, prev_count: usize) -> StatusSnapshot {
    let stamp = web::path().metadata().ok().and_then(|m| Some((m.len(), m.modified().ok()?)));
    let domain_count = if stamp != prev_stamp {
        if stamp.is_some() { web::load_domains().len() } else { 0 }
    } else {
        prev_count
    };
    let rules_path = engine::rules_path();
    let rules_meta = rules_path.metadata().ok();
    let web_enabled = web::is_enabled();
    let web_health = Some(if web_enabled { web::health() } else { web::Health::Disabled });
    let listing = quarantine::list_with_status();
    StatusSnapshot {
        generation: 0,
        protected: guard::is_running(),
        service_installed: service::is_installed(),
        service_running: service::running(),
        amsi_installed: amsi::is_installed(),
        amsi_status: amsi::status(),
        driver_installed: driver::is_driver_installed(),
        driver_status: driver::status(),
        web_enabled,
        web_health,
        domain_count,
        domain_stamp: stamp,
        vpn: vpn::view(),
        vault_exists: vault::exists(),
        rules: rules_meta.is_some(),
        rules_modified: rules_meta.and_then(|m| m.modified().ok()),
        clam: clam::is_installed(),
        items: listing.items,
        quarantine_unreadable: listing.unreadable,
        quarantine_error: listing.dir_error,
        events: store::recent_events(200),
        startup: Some(collect_startup()),
    }
}

fn wipe_str(s: &mut String) {
    // SAFETY: zero bytes are valid UTF-8.
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
    s.clear();
}

type StartupSnapshot = (Vec<optimize::StartupItem>, Vec<optimize::DisabledItem>);

#[derive(Default)]
struct Shared {
    /// What the background task is doing, if one is running.
    task: Mutex<Option<String>>,
    /// Result of the last action: (severity, text).
    message: Mutex<Option<(MessageLevel, String)>>,
    /// Latest periodic status snapshot computed off the UI thread.
    status: Mutex<Option<StatusSnapshot>>,
    /// Generation counter incremented on refresh start and status invalidation.
    status_generation: AtomicU64,
    /// Prevents overlapping background status refreshes when disk or SCM queries are slow.
    refresh_in_flight: AtomicBool,
    /// Signals that state changed and a fresh background refresh should start as soon as possible.
    refresh_dirty: AtomicBool,
    /// Cached live Web Shield health status (probed off the UI thread).
    web_status: Mutex<Option<(web::Health, String)>>,
    /// Cached firewall block list refreshed on demand.
    firewall_apps: Mutex<Option<Result<Vec<String>, String>>>,
    /// Cached shadow copy snapshots refreshed on demand.
    snapshots: Mutex<Option<Result<Vec<rollback::Snapshot>, String>>>,
    /// Unlocked password vault with lock generation counter (wiped on lock/exit).
    vault: Mutex<VaultSlot>,
    /// Set by background add-entry worker on success so the UI wipes the form draft only after persistence.
    clear_vault_draft: AtomicBool,
    /// Cached optimizer junk scan result.
    junk: Mutex<Option<Result<optimize::JunkReport, String>>>,
    /// Camera and microphone use, read on demand.
    access: Mutex<Option<Result<Vec<privacy::Access>, String>>>,
    /// Apps with updates waiting, read on demand from winget.
    updates: Mutex<Option<Result<Vec<privacy::Update>, String>>>,
    /// Set once an update has been handed to the new copy, which replaces this one after it closes.
    quit: AtomicBool,
    /// Tracks an active private password clipboard write so it clears after timeout, lock, or exit if unchanged.
    clipboard: SecretClipboard,
}

struct App {
    logo: Option<egui::TextureHandle>,
    page: Page,
    filter: ActivityFilter,
    shared: Arc<Shared>,
    scan: Option<Arc<Scan>>,
    checked: Option<Instant>,
    status_loaded: bool,
    protected: bool,
    service_installed: bool,
    service_running: bool,
    amsi_installed: bool,
    amsi_status: String,
    driver_installed: bool,
    driver_status: String,
    web_enabled: bool,
    web_health: Option<web::Health>,
    domain_count: usize,
    domain_stamp: Option<(u64, std::time::SystemTime)>,
    vpn: vpn::VpnView,
    vault_exists: bool,
    vault_pass: String,
    vault_confirm: String,
    vault_search: String,
    new_title: String,
    new_user: String,
    new_pass: String,
    new_url: String,
    new_notes: String,
    gen_len: usize,
    generated: String,
    revealed: HashSet<String>,
    confirm_vault_delete: Option<String>,
    rules: bool,
    rules_modified: Option<std::time::SystemTime>,
    clam: bool,
    items: Vec<quarantine::Item>,
    quarantine_unreadable: usize,
    quarantine_error: Option<String>,
    events: Vec<store::Event>,
    startup: Option<Result<StartupSnapshot, String>>,
    confirm_delete: Option<String>,
}

impl Drop for App {
    fn drop(&mut self) {
        self.shared.clipboard.clear_now();
        wipe_str(&mut self.vault_pass);
        wipe_str(&mut self.vault_confirm);
        wipe_str(&mut self.new_pass);
        wipe_str(&mut self.new_notes);
        wipe_str(&mut self.generated);
    }
}

pub fn run() -> Result<(), String> {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../docs/brand/icon.png"))
        .map_err(|e| e.to_string())?;
    let logo = egui::ColorImage::from_rgba_unmultiplied([icon.width as usize, icon.height as usize], &icon.rgba);
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_icon(icon).with_inner_size([960.0, 700.0]).with_min_inner_size([640.0, 480.0]),
        #[cfg(feature = "screenshot")] // eframe can only save screenshots with this renderer.
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    eframe::run_native("Holdfast", options, Box::new(|cc| {
        style(&cc.egui_ctx);
        let page = match std::env::var("HOLDFAST_PAGE").as_deref() {
            Ok("dashboard") => Page::Dashboard,
            Ok("shields") => Page::Shields,
            Ok("vpn") => Page::Vpn,
            Ok("vault") => Page::Vault,
            Ok("optimize") => Page::Optimize,
            Ok("privacy") => Page::Privacy,
            Ok("quarantine") => Page::Quarantine,
            Ok("activity") => Page::Activity,
            _ => Page::Home,
        };
        let mut app = App::new(page);
        app.logo = Some(cc.egui_ctx.load_texture("Holdfast", logo, egui::TextureOptions::LINEAR));
        Ok(Box::new(app))
    }))
    .map_err(|e| e.to_string())
}

impl App {
    fn new(page: Page) -> Self {
        Self {
            logo: None,
            page,
            filter: ActivityFilter::All,
            shared: Arc::default(),
            scan: None,
            checked: None,
            status_loaded: false,
            protected: false,
            service_installed: false,
            service_running: false,
            amsi_installed: false,
            amsi_status: String::new(),
            driver_installed: false,
            driver_status: String::new(),
            web_enabled: false,
            web_health: None,
            domain_count: 0,
            domain_stamp: None,
            vpn: vpn::VpnView::default(),
            vault_exists: false,
            vault_pass: String::new(),
            vault_confirm: String::new(),
            vault_search: String::new(),
            new_title: String::new(),
            new_user: String::new(),
            new_pass: String::new(),
            new_url: String::new(),
            new_notes: String::new(),
            gen_len: 20,
            generated: String::new(),
            revealed: HashSet::new(),
            confirm_vault_delete: None,
            rules: false,
            rules_modified: None,
            clam: false,
            items: vec![],
            quarantine_unreadable: 0,
            quarantine_error: None,
            events: vec![],
            startup: None,
            confirm_delete: None,
        }
    }
}

fn style(ctx: &egui::Context) {
    ctx.set_theme(egui::Theme::Light);
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = egui::vec2(10.0, 8.0);
        s.spacing.button_padding = egui::vec2(14.0, 8.0);
        for (style, size) in [(egui::TextStyle::Body, 15.0), (egui::TextStyle::Button, 15.0), (egui::TextStyle::Small, 13.0)] {
            s.text_styles.get_mut(&style).unwrap().size = size;
        }
        let v = &mut s.visuals;
        v.panel_fill = PAPER;
        v.override_text_color = Some(INK);
        for w in [&mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active] {
            w.corner_radius = CornerRadius::same(4);
            w.bg_stroke = Stroke::new(1.0, LINE);
            w.weak_bg_fill = CARD;
        }
        v.widgets.hovered.bg_stroke = Stroke::new(1.5, SAFE);
        v.widgets.active.bg_stroke = Stroke::new(2.0, SAFE);
    });
}

fn ago(time: u64) -> String {
    match store::now().saturating_sub(time) {
        s @ 0..60 => format!("{s} s ago"),
        s @ 60..3600 => format!("{} min ago", s / 60),
        s @ 3600..86400 => format!("{} h ago", s / 3600),
        s => format!("{} d ago", s / 86400),
    }
}

fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.0} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(CARD)
        .stroke(Stroke::new(1.0, LINE))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::same(18))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

fn primary(text: &str, fill: Color32) -> egui::Button<'static> {
    egui::Button::new(RichText::new(text).color(Color32::WHITE).strong()).fill(fill)
}

fn event_badge(kind: &str) -> (&'static str, Color32) {
    match kind {
        "blocked" => ("Blocked", ALERT),
        "warning" => ("Warning", WARN),
        _ => ("Info", SAFE),
    }
}

fn is_scan_event(e: &store::Event) -> bool {
    e.text.starts_with("Quick scan: ")
        || e.text.starts_with("Full scan: ")
        || e.text.starts_with("Folder scan: ")
}

fn scan_checked_count(p: &Progress) -> u64 {
    p.scanned.load(Ordering::Relaxed) + p.cached.load(Ordering::Relaxed)
}

fn scan_result_color(summary: &scan::Summary, remaining_findings: usize) -> Color32 {
    if remaining_findings > 0 {
        ALERT
    } else if summary.gaps.is_empty() {
        SAFE
    } else {
        WARN
    }
}

fn startup_counts(active: &[optimize::StartupItem]) -> (usize, usize) {
    let tm_disabled = active.iter().filter(|i| i.disabled_in_task_manager).count();
    let enabled = active.len() - tm_disabled;
    (enabled, tm_disabled)
}

fn format_startup_summary(active: &[optimize::StartupItem], disabled: &[optimize::DisabledItem]) -> String {
    let (enabled, tm_disabled) = startup_counts(active);
    if tm_disabled > 0 {
        format!(
            "{enabled} active startup item(s), {tm_disabled} disabled in Task Manager, {} switched off by Holdfast",
            disabled.len()
        )
    } else {
        format!("{enabled} active startup item(s), {} switched off by Holdfast", disabled.len())
    }
}

struct DashboardOverview {
    protection_color: Color32,
    protection_title: &'static str,
    protection_detail: &'static str,
    last_scan_color: Color32,
    last_scan_title: String,
    last_scan_detail: String,
    quarantine_color: Color32,
    quarantine_title: String,
    quarantine_detail: String,
    vpn_color: Color32,
    vpn_title: &'static str,
    vpn_detail: String,
    vault_state: VaultViewState,
    vault_color: Color32,
    vault_title: &'static str,
    vault_detail: String,
    startup_color: Color32,
    startup_title: String,
    startup_detail: String,
    recent_events: Option<Vec<store::Event>>,
}

fn dashboard_card(ui: &mut Ui, heading: &str, color: Color32, title: &str, detail: &str, action: &str) -> bool {
    card(ui, |ui| {
        let mut clicked = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new(heading).size(16.0).strong());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button(action).clicked() {
                    clicked = true;
                }
            });
        });
        ui.add_space(4.0);
        ui.add(egui::Label::new(RichText::new(title).size(18.0).strong().color(color)).wrap());
        ui.add(egui::Label::new(RichText::new(detail).small().color(SOFT)).wrap());
        clicked
    })
}

fn web_health_color(health: web::Health) -> Color32 {
    match health {
        web::Health::Active => SAFE,
        web::Health::NoDomains | web::Health::Down => WARN,
        web::Health::Disabled => SOFT,
    }
}

fn format_uninstall_service_message(msg: String) -> String {
    if msg.contains("quarantine --service") {
        msg
    } else {
        format!("{msg} {SERVICE_QUARANTINE_HINT}")
    }
}

fn pill(ui: &mut Ui, item: ShieldPill) {
    let (color, border, state) = item.state.style();
    let text = format!("{}: {state}", item.label);
    egui::Frame::new()
        .fill(PAPER)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).small().color(color).strong()).on_hover_text(item.detail);
        });
}

impl App {
    fn busy(&self) -> bool {
        self.shared.task.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    fn set_message(&self, level: MessageLevel, text: impl Into<String>) {
        *self.shared.message.lock().unwrap_or_else(|e| e.into_inner()) = Some((level, text.into()));
    }

    fn start(&mut self, label: &str, work: impl FnOnce(&Shared) -> Result<String, String> + Send + 'static) {
        self.start_with_level(label, move |shared| work(shared).map(|s| (MessageLevel::Success, s)));
    }

    fn start_with_level(
        &mut self,
        label: &str,
        work: impl FnOnce(&Shared) -> Result<(MessageLevel, String), String> + Send + 'static,
    ) {
        {
            let mut task = self.shared.task.lock().unwrap_or_else(|e| e.into_inner());
            if task.is_some() {
                return;
            }
            *task = Some(label.into());
        }
        *self.shared.message.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let shared = self.shared.clone();
        std::thread::spawn(move || {
            let _guard = TaskGuard(shared.clone());
            let result = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| work(&shared))) {
                Ok(r) => r,
                Err(_) => Err("Background task stopped unexpectedly.".into()),
            };
            *shared.message.lock().unwrap_or_else(|e| e.into_inner()) = Some(match result {
                Ok((level, s)) => (level, s),
                Err(e) => (MessageLevel::Error, e),
            });
        });
        self.invalidate_status();
    }

    fn invalidate_status(&mut self) {
        self.checked = None;
        self.shared.status_generation.fetch_add(1, Ordering::AcqRel);
        self.shared.refresh_dirty.store(true, Ordering::Release);
    }

    fn start_scan(&mut self, title: &'static str, targets: Vec<PathBuf>, quick: bool, use_cache: bool) {
        let scan = Arc::new(Scan { title, progress: Progress::default(), result: OnceLock::new() });
        self.scan = Some(scan.clone());
        self.start("Loading detection engines", move |shared| {
            win::lower_priority();
            let clam = clam::start();
            let engine = Engine::load();
            *shared.task.lock().unwrap() = Some(title.into());
            scan::run(&engine, &targets, quick, use_cache, &scan.progress);
            let summary = scan.result.get_or_init(|| scan.progress.summary(&engine));
            let kind = if summary.gaps.is_empty() && summary.found == 0 { "info" } else { "warning" };
            let mut text = format!("{title}: {}", summary.headline());
            for gap in &summary.gaps {
                text.push(' ');
                text.push_str(gap);
            }
            store::log_event(kind, text);
            clam.map(|_| String::new()).map_err(|e| format!("Scanned without ClamAV: {e}"))
        });
    }

    fn refresh_firewall(&mut self) {
        let shared = self.shared.clone();
        self.start("Checking Windows Firewall rules", move |_| {
            let res = firewall::list();
            *shared.firewall_apps.lock().unwrap() = Some(res.clone());
            res.map(|a| format!("{} program(s) blocked by Holdfast", a.len()))
        });
    }

    fn refresh_snapshots(&mut self) {
        let shared = self.shared.clone();
        self.start("Listing shadow copy snapshots", move |_| {
            let res = rollback::list();
            *shared.snapshots.lock().unwrap() = Some(res.clone());
            res.map(|s| format!("Found {} shadow copy snapshot(s)", s.len()))
        });
    }

    fn refresh_startup(&mut self) {
        self.start("Reading startup programs", |_| {
            let (active, disabled) = collect_startup()?;
            Ok(format_startup_summary(&active, &disabled))
        });
    }

    fn apply_snapshot(&mut self, snap: StatusSnapshot) {
        self.status_loaded = true;
        self.protected = snap.protected;
        self.service_installed = snap.service_installed;
        self.service_running = snap.service_running;
        self.amsi_installed = snap.amsi_installed;
        self.amsi_status = snap.amsi_status;
        self.driver_installed = snap.driver_installed;
        self.driver_status = snap.driver_status;
        self.web_enabled = snap.web_enabled;
        self.web_health = snap.web_health;
        self.domain_count = snap.domain_count;
        self.domain_stamp = snap.domain_stamp;
        self.vpn = snap.vpn;
        self.vault_exists = snap.vault_exists;
        self.rules = snap.rules;
        self.rules_modified = snap.rules_modified;
        self.clam = snap.clam;
        self.items = snap.items;
        self.quarantine_unreadable = snap.quarantine_unreadable;
        self.quarantine_error = snap.quarantine_error;
        self.events = snap.events;
        self.startup = snap.startup;
    }

    fn drain_status(&mut self) -> bool {
        let snap = self.shared.status.lock().unwrap_or_else(|e| e.into_inner()).take();
        let current = self.shared.status_generation.load(Ordering::Acquire);
        if let Some(snap) = snap
            && snap.generation >= current
        {
            self.apply_snapshot(snap);
            true
        } else {
            false
        }
    }

    fn refresh(&mut self, ctx: &egui::Context) {
        self.refresh_with(Some(ctx.clone()), collect_status);
    }

    /// Applies any completed background status snapshot and spawns at most one background refresh when due.
    /// Never blocks the UI thread on disk, registry, SCM, or VPN queries.
    fn refresh_with<F>(&mut self, ctx: Option<egui::Context>, collect: F) -> bool
    where
        F: FnOnce(Option<(u64, std::time::SystemTime)>, usize) -> StatusSnapshot + Send + 'static,
    {
        self.drain_status();
        let dirty = self.shared.refresh_dirty.load(Ordering::Acquire);
        let due = dirty || self.checked.is_none() || self.checked.is_some_and(|t| t.elapsed() >= Duration::from_secs(1));
        if !due {
            return false;
        }
        if self
            .shared
            .refresh_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return false;
        }
        self.shared.refresh_dirty.store(false, Ordering::Release);
        let generation = self.shared.status_generation.fetch_add(1, Ordering::AcqRel) + 1;
        self.checked = Some(Instant::now());
        let shared = self.shared.clone();
        let prev_stamp = self.domain_stamp;
        let prev_count = self.domain_count;
        std::thread::spawn(move || {
            let _guard = RefreshGuard(shared.clone());
            if let Ok(mut snap) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || collect(prev_stamp, prev_count))) {
                snap.generation = generation;
                *shared.status.lock().unwrap_or_else(|e| e.into_inner()) = Some(snap);
            }
            if let Some(ctx) = ctx {
                ctx.request_repaint();
            }
        });
        true
    }

    fn home_protection_banner(&self) -> (Color32, &'static str, &'static str) {
        if !self.status_loaded {
            return (SOFT, "Checking...", "Reading protection, service, and detection rule status.");
        }
        let any_guard = self.protected || self.service_running;
        match (self.service_running, self.protected, self.rules) {
            (true, _, _) => (INK, "Windows service is running", "The service uses its own detection rules and quarantine. This window shows your accountâ€™s rules and scans."),
            (false, true, true) => (INK, "Background guard is running", "Run a scan to check that your detection rules load correctly."),
            (_, _, false) if any_guard => (WARN, "Protection is on, rules are missing", "Download the detection rules to catch real malware."),
            _ => (ALERT, "Protection is off", "Holdfast only checks files when you run a scan."),
        }
    }

    fn vault_view_state(&self, is_unlocked: bool) -> VaultViewState {
        if !self.status_loaded {
            VaultViewState::Checking
        } else if !self.vault_exists {
            VaultViewState::Create
        } else if !is_unlocked {
            VaultViewState::Locked
        } else {
            VaultViewState::Unlocked
        }
    }

    fn quarantine_listing_status(&self) -> quarantine::Listing {
        quarantine::Listing {
            items: Vec::new(),
            unreadable: self.quarantine_unreadable,
            dir_error: self.quarantine_error.clone(),
        }
    }

    fn quarantine_incomplete(&self) -> bool {
        self.quarantine_listing_status().is_incomplete()
    }

    fn quarantine_incomplete_message(&self) -> Option<String> {
        self.quarantine_listing_status().summary()
    }

    fn quarantine_tab_label(&self) -> String {
        if !self.status_loaded {
            "Quarantine (Checking...)".into()
        } else if self.quarantine_unreadable > 0 {
            format!("Quarantine ({} + {} unreadable)", self.items.len(), self.quarantine_unreadable)
        } else if self.quarantine_error.is_some() {
            format!("Quarantine ({}, incomplete)", self.items.len())
        } else {
            format!("Quarantine ({})", self.items.len())
        }
    }

    fn quarantine_empty_message(&self) -> Option<&'static str> {
        if !self.status_loaded {
            Some("Checking...")
        } else if self.quarantine_incomplete() {
            None
        } else if self.items.is_empty() {
            Some("Quarantine is empty. Threats Holdfast removes are kept here so you can undo a mistake.")
        } else {
            None
        }
    }

    fn effective_web_health(&self) -> Option<web::Health> {
        if let Some((h, _)) = self.shared.web_status.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            return Some(*h);
        }
        self.web_health
    }

    fn shield_pill_states(&self) -> [ShieldPill; 5] {
        if !self.status_loaded {
            return [
                ShieldPill { label: "Service", state: PillState::Checking, detail: "Checking Windows service status." },
                ShieldPill { label: "AMSI", state: PillState::Checking, detail: "Checking AMSI registration." },
                ShieldPill { label: "Web Shield", state: PillState::Checking, detail: "Checking Web Shield status." },
                ShieldPill { label: "VPN", state: PillState::Checking, detail: "Checking WireGuard VPN status." },
                ShieldPill { label: "Kernel Driver", state: PillState::Checking, detail: "Checking kernel minifilter registration." },
            ];
        }
        let service_pill = if self.service_running {
            ShieldPill {
                label: "Service",
                state: PillState::Installed,
                detail: "Windows service is running, but this user session cannot verify its SYSTEM rules or quarantine.",
            }
        } else if self.service_installed {
            ShieldPill {
                label: "Service",
                state: PillState::Degraded,
                detail: "Windows service is installed but currently stopped.",
            }
        } else {
            ShieldPill {
                label: "Service",
                state: PillState::Unavailable,
                detail: "Windows service is not installed.",
            }
        };
        let amsi_pill = if self.amsi_installed {
            ShieldPill {
                label: "AMSI",
                state: PillState::Installed,
                detail: "AMSI provider is registered in Windows; live loading in script hosts is not verified.",
            }
        } else {
            ShieldPill {
                label: "AMSI",
                state: PillState::Unavailable,
                detail: "AMSI script shield is not installed.",
            }
        };
        let web_pill = if !self.web_enabled {
            ShieldPill {
                label: "Web Shield",
                state: PillState::Unavailable,
                detail: "System-wide DNS Web Shield is off.",
            }
        } else {
            match self.effective_web_health() {
                Some(web::Health::Active) => ShieldPill {
                    label: "Web Shield",
                    state: PillState::Active,
                    detail: "DNS listener is active on 127.0.0.53 with blocked domains loaded.",
                },
                Some(web::Health::NoDomains) => ShieldPill {
                    label: "Web Shield",
                    state: PillState::Degraded,
                    detail: "DNS listener answers on 127.0.0.53, but no domains are loaded so nothing is blocked.",
                },
                Some(web::Health::Down) => ShieldPill {
                    label: "Web Shield",
                    state: PillState::Degraded,
                    detail: "Web Shield is configured, but nothing answers on 127.0.0.53.",
                },
                Some(web::Health::Disabled) => ShieldPill {
                    label: "Web Shield",
                    state: PillState::Unavailable,
                    detail: "System-wide DNS Web Shield is off.",
                },
                None => ShieldPill {
                    label: "Web Shield",
                    state: PillState::Configured,
                    detail: "Web Shield is configured; live DNS listener health has not been confirmed yet.",
                },
            }
        };
        let vpn_pill = match self.vpn.health {
            vpn::VpnHealth::Active => ShieldPill {
                label: "VPN",
                state: PillState::Active,
                detail: "WireGuard tunnel is running and the server answered.",
            },
            vpn::VpnHealth::RunningUnverified => ShieldPill {
                label: "VPN",
                state: PillState::Configured,
                detail: "WireGuard tunnel service is running; run as administrator to confirm server handshake.",
            },
            vpn::VpnHealth::NoHandshake => ShieldPill {
                label: "VPN",
                state: PillState::Degraded,
                detail: "WireGuard tunnel is running, but the server has not answered yet.",
            },
            vpn::VpnHealth::HandshakeError => ShieldPill {
                label: "VPN",
                state: PillState::Degraded,
                detail: "WireGuard tunnel is running, but handshake status could not be checked.",
            },
            vpn::VpnHealth::StoppedWithError => ShieldPill {
                label: "VPN",
                state: PillState::Degraded,
                detail: "WireGuard tunnel stopped with an error.",
            },
            vpn::VpnHealth::Transitioning => ShieldPill {
                label: "VPN",
                state: PillState::Configured,
                detail: "WireGuard tunnel is turning on or off.",
            },
            vpn::VpnHealth::Configured => ShieldPill {
                label: "VPN",
                state: PillState::Configured,
                detail: "WireGuard configuration is imported, but the tunnel is off.",
            },
            vpn::VpnHealth::NotConfigured | vpn::VpnHealth::ClientMissing | vpn::VpnHealth::Unavailable => ShieldPill {
                label: "VPN",
                state: PillState::Unavailable,
                detail: "WireGuard VPN is not set up or status is unavailable.",
            },
        };
        let driver_pill = if self.driver_installed {
            ShieldPill {
                label: "Kernel Driver",
                state: PillState::Installed,
                detail: "HoldfastMini service key is registered; active kernel port connection is not verified.",
            }
        } else {
            ShieldPill {
                label: "Kernel Driver",
                state: PillState::Unavailable,
                detail: "Stage 3 kernel minifilter is not installed.",
            }
        };
        [service_pill, amsi_pill, web_pill, vpn_pill, driver_pill]
    }

    fn shield_pills(&self, ui: &mut Ui) {
        let pills = self.shield_pill_states();
        ui.horizontal_wrapped(|ui| {
            for item in pills {
                pill(ui, item);
            }
        });
    }

    fn detection_rules_summary(&self) -> String {
        if !self.status_loaded {
            return "Checking detection rules...".into();
        }
        match self.rules_modified.and_then(|t| t.elapsed().ok()) {
            Some(a) => format!("Rules updated {}, {} web/scam domains loaded", ago(store::now() - a.as_secs()), self.domain_count),
            None => "Rules not downloaded yet".into(),
        }
    }

    fn vpn_status_banner(&self) -> (Color32, &'static str, &str) {
        if !self.status_loaded {
            return (SOFT, "Checking...", "Reading WireGuard VPN status.");
        }
        let detail_or = |fallback: &'static str| -> &str {
            if self.vpn.summary.is_empty() { fallback } else { self.vpn.summary.as_str() }
        };
        match self.vpn.health {
            vpn::VpnHealth::Active => (SAFE, "VPN is active", detail_or("Connected and server answered.")),
            vpn::VpnHealth::RunningUnverified => (
                INK,
                "VPN tunnel running (unverified)",
                detail_or("Tunnel service is running. Run as administrator to confirm whether the server answers."),
            ),
            vpn::VpnHealth::NoHandshake => (
                WARN,
                "VPN degraded (no server answer)",
                detail_or("Tunnel is running, but the server has not answered yet."),
            ),
            vpn::VpnHealth::HandshakeError => (
                WARN,
                "VPN degraded (server check failed)",
                detail_or("Tunnel is running, but WireGuard could not report handshake status."),
            ),
            vpn::VpnHealth::StoppedWithError => (
                WARN,
                "VPN degraded (stopped with error)",
                detail_or("WireGuard stopped with an error."),
            ),
            vpn::VpnHealth::Transitioning => (INK, "VPN is changing state", detail_or("The VPN is turning on or off.")),
            vpn::VpnHealth::ClientMissing => (WARN, "WireGuard not installed", detail_or("WireGuard for Windows is not installed.")),
            vpn::VpnHealth::NotConfigured => (SOFT, "VPN not configured", detail_or("No WireGuard configuration imported.")),
            vpn::VpnHealth::Configured => (SOFT, "VPN is disconnected", detail_or("Disconnected")),
            vpn::VpnHealth::Unavailable => (WARN, "VPN status unavailable", detail_or("VPN status could not be read.")),
        }
    }

    fn dashboard_last_scan(&self) -> (Color32, String, String) {
        if let Some(scan) = &self.scan {
            let p = &scan.progress;
            let checked = scan_checked_count(p);
            if let Some(summary) = scan.result.get() {
                let remaining = p.findings.lock().unwrap_or_else(|e| e.into_inner()).len();
                let color = scan_result_color(summary, remaining);
                let title = format!("{}: {}", scan.title, summary.headline());
                let mut detail = format!("{checked} files checked");
                if summary.found > remaining {
                    detail += &format!(", {} moved to quarantine", summary.found - remaining);
                }
                for gap in &summary.gaps {
                    detail.push(' ');
                    detail.push_str(gap);
                }
                return (color, title, detail);
            }
            return (SOFT, format!("{}: in progress", scan.title), format!("{checked} files checked"));
        }
        if !self.status_loaded {
            return (SOFT, "Checking...".into(), "Reading recent scan history.".into());
        }
        if let Some(e) = self.events.iter().find(|e| is_scan_event(e)) {
            let (_, color) = event_badge(&e.kind);
            (color, e.text.clone(), ago(e.time))
        } else {
            (SOFT, "No scans recorded yet".into(), "Run a Quick or Full scan from Home.".into())
        }
    }

    fn dashboard_quarantine(&self) -> (Color32, String, String) {
        if !self.status_loaded {
            return (SOFT, "Checking...".into(), "Reading quarantine items.".into());
        }
        if let Some(problem) = self.quarantine_incomplete_message() {
            let count = self.items.len();
            let title = match (count, self.quarantine_unreadable) {
                (0, 0) => "Quarantine unreadable".into(),
                (0, 1) => "1 unreadable quarantine item".into(),
                (0, u) => format!("{u} unreadable quarantine items"),
                (1, 0) => "1 quarantined item (incomplete)".into(),
                (n, 0) => format!("{n} quarantined items (incomplete)"),
                (1, u) => format!("1 item, {u} unreadable"),
                (n, u) => format!("{n} items, {u} unreadable"),
            };
            let detail = if let Some(latest) = self.items.iter().max_by_key(|i| i.time) {
                format!(
                    "{problem} Most recent readable: {} ({}, {})",
                    latest.threat,
                    latest.path.display(),
                    ago(latest.time)
                )
            } else {
                problem
            };
            return (WARN, title, detail);
        }
        if self.items.is_empty() {
            (SAFE, "0 items".into(), self.quarantine_empty_message().unwrap_or("Quarantine is empty.").into())
        } else {
            let count = self.items.len();
            let title = if count == 1 {
                "1 quarantined item".into()
            } else {
                format!("{count} quarantined items")
            };
            let latest = self.items.iter().max_by_key(|i| i.time).expect("non-empty");
            let detail = format!("Most recent: {} ({}, {})", latest.threat, latest.path.display(), ago(latest.time));
            (WARN, title, detail)
        }
    }

    fn dashboard_vault(&self) -> (VaultViewState, Color32, &'static str, String) {
        let unlocked_entries = self
            .shared
            .vault
            .lock()
            .ok()
            .and_then(|slot| slot.unlocked.as_ref().map(|v| v.data.entries.len()));
        let state = self.vault_view_state(unlocked_entries.is_some());
        match state {
            VaultViewState::Checking => (state, SOFT, "Checking...", "Reading password vault status.".into()),
            VaultViewState::Create => (state, SOFT, "Not created", "No local password vault exists yet.".into()),
            VaultViewState::Locked => (state, SAFE, "Locked", "Encrypted password vault exists on disk.".into()),
            VaultViewState::Unlocked => {
                let n = unlocked_entries.unwrap_or(0);
                let detail = if n == 1 { "1 saved entry".into() } else { format!("{n} saved entries") };
                (state, SAFE, "Unlocked", detail)
            }
        }
    }

    fn dashboard_startup(&self) -> (Color32, String, String) {
        if !self.status_loaded {
            return (SOFT, "Checking...".into(), "Reading startup programs.".into());
        }
        match &self.startup {
            None => (SOFT, "Not checked yet".into(), "Open Optimize to refresh startup programs.".into()),
            Some(Err(e)) => (ALERT, "Could not read startup items".into(), e.clone()),
            Some(Ok((active, disabled))) => {
                let (enabled, _) = startup_counts(active);
                let title = if enabled == 1 {
                    "1 active startup item".into()
                } else {
                    format!("{enabled} active startup items")
                };
                (INK, title, format_startup_summary(active, disabled))
            }
        }
    }

    fn dashboard_recent_events(&self) -> Option<&[store::Event]> {
        if !self.status_loaded {
            None
        } else {
            Some(&self.events[..self.events.len().min(DASHBOARD_RECENT_EVENTS)])
        }
    }

    fn dashboard_overview(&self) -> DashboardOverview {
        let (protection_color, protection_title, protection_detail) = self.home_protection_banner();
        let (last_scan_color, last_scan_title, last_scan_detail) = self.dashboard_last_scan();
        let (quarantine_color, quarantine_title, quarantine_detail) = self.dashboard_quarantine();
        let (vpn_color, vpn_title, vpn_detail) = self.vpn_status_banner();
        let (vault_state, vault_color, vault_title, vault_detail) = self.dashboard_vault();
        let (startup_color, startup_title, startup_detail) = self.dashboard_startup();
        let recent_events = self.dashboard_recent_events().map(|slice| slice.to_vec());
        DashboardOverview {
            protection_color,
            protection_title,
            protection_detail,
            last_scan_color,
            last_scan_title,
            last_scan_detail,
            quarantine_color,
            quarantine_title,
            quarantine_detail,
            vpn_color,
            vpn_title,
            vpn_detail: vpn_detail.to_owned(),
            vault_state,
            vault_color,
            vault_title,
            vault_detail,
            startup_color,
            startup_title,
            startup_detail,
            recent_events,
        }
    }

    fn dashboard_page(&mut self, ui: &mut Ui) {
        let view = self.dashboard_overview();

        card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new(view.protection_title).size(26.0).strong().color(view.protection_color));
                    ui.label(RichText::new(view.protection_detail).color(SOFT));
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Shields").clicked() {
                        self.page = Page::Shields;
                    }
                    if ui.button("Manage protection").clicked() {
                        self.page = Page::Home;
                    }
                });
            });
            ui.add_space(6.0);
            self.shield_pills(ui);
            ui.add_space(4.0);
            ui.label(RichText::new(self.detection_rules_summary()).small().color(SOFT));
        });

        let vault_action = match view.vault_state {
            VaultViewState::Create => "Create vault",
            VaultViewState::Locked => "Unlock vault",
            VaultViewState::Checking | VaultViewState::Unlocked => "Open vault",
        };
        let two_cols = ui.available_width() >= 680.0;
        if two_cols {
            ui.columns(2, |cols| {
                if dashboard_card(&mut cols[0], "Last Scan", view.last_scan_color, &view.last_scan_title, &view.last_scan_detail, "Open scans") {
                    self.page = Page::Home;
                }
                if dashboard_card(
                    &mut cols[1],
                    "Quarantine",
                    view.quarantine_color,
                    &view.quarantine_title,
                    &view.quarantine_detail,
                    "Open quarantine",
                ) {
                    self.page = Page::Quarantine;
                }
            });
            ui.columns(2, |cols| {
                if dashboard_card(&mut cols[0], "VPN", view.vpn_color, view.vpn_title, &view.vpn_detail, "Open VPN") {
                    self.page = Page::Vpn;
                }
                if dashboard_card(&mut cols[1], "Password Vault", view.vault_color, view.vault_title, &view.vault_detail, vault_action) {
                    self.page = Page::Vault;
                }
            });
        } else {
            if dashboard_card(ui, "Last Scan", view.last_scan_color, &view.last_scan_title, &view.last_scan_detail, "Open scans") {
                self.page = Page::Home;
            }
            if dashboard_card(ui, "Quarantine", view.quarantine_color, &view.quarantine_title, &view.quarantine_detail, "Open quarantine") {
                self.page = Page::Quarantine;
            }
            if dashboard_card(ui, "VPN", view.vpn_color, view.vpn_title, &view.vpn_detail, "Open VPN") {
                self.page = Page::Vpn;
            }
            if dashboard_card(ui, "Password Vault", view.vault_color, view.vault_title, &view.vault_detail, vault_action) {
                self.page = Page::Vault;
            }
        }

        if dashboard_card(ui, "Optimizer Startup", view.startup_color, &view.startup_title, &view.startup_detail, "Open optimizer") {
            self.page = Page::Optimize;
        }

        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Recent Activity").size(16.0).strong());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("View all").clicked() {
                        self.page = Page::Activity;
                    }
                });
            });
            ui.add_space(4.0);
            match &view.recent_events {
                None => {
                    ui.label(RichText::new("Checking...").color(SOFT));
                }
                Some(events) if events.is_empty() => {
                    ui.label(RichText::new("No recent activity yet.").color(SOFT));
                }
                Some(events) => {
                    for e in events {
                        let (word, color) = event_badge(&e.kind);
                        ui.label(RichText::new(format!("{word}, {}", ago(e.time))).small().color(color));
                        ui.add(egui::Label::new(&e.text).wrap());
                        ui.add_space(4.0);
                    }
                }
            }
        });
    }

    fn home(&mut self, ui: &mut Ui) {
        let busy = self.busy();
        if let Some(version) = release::found() {
            card(ui, |ui| {
                ui.label(RichText::new(format!("Holdfast {version} is available")).size(18.0).strong());
                ui.label(RichText::new("It is signed by the Holdfast maintainer and checked before anything changes. Holdfast closes, updates and reopens; protection restarts within seconds.").color(SOFT));
                ui.add_enabled_ui(!busy, |ui| {
                    if ui.add(primary("Install update", SAFE)).clicked() {
                        self.start("Downloading and checking the update", |s| {
                            let m = release::check()?.ok_or("this copy is already up to date")?;
                            release::install(&m, std::process::id())?;
                            s.quit.store(true, Ordering::Relaxed);
                            Ok(format!("Installing Holdfast {}", m.version))
                        });
                    }
                });
            });
        }
        card(ui, |ui| {
            let (color, title, text) = self.home_protection_banner();
            ui.horizontal_wrapped(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new(title).size(26.0).strong().color(color));
                    ui.label(RichText::new(text).color(SOFT));
                });
                if self.status_loaded {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.add_enabled_ui(!busy, |ui| {
                            if self.protected {
                                if ui.button("Turn off").clicked() {
                                    self.start("Turning protection off", |_| guard::turn_off().map(|_| "Protection is off".into()));
                                }
                            } else if ui.add(primary("Turn on", SAFE)).clicked() {
                                self.start("Turning protection on", |s| {
                                    if !engine::rules_path().exists() {
                                        *s.task.lock().unwrap() = Some("Downloading detection rules".into());
                                        update::run()?;
                                    }
                                    guard::turn_on().map(|_| "Protection is on and will start when you sign in".into())
                                });
                            }
                        });
                    });
                }
            });
            ui.add_space(6.0);
            self.shield_pills(ui);
        });

        card(ui, |ui| {
            ui.label(RichText::new("Scan").size(18.0).strong());
            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.add(primary("Quick scan", SAFE)).on_hover_text("Recent downloads, desktop and temp files, plus startup items and running programs").clicked() {
                        self.start_scan("Quick scan", scan::quick_targets(), true, true);
                    }
                    if ui.button("Full scan").on_hover_text("Every file on every internal drive").clicked() {
                        self.start_scan("Full scan", win::fixed_drives(), false, false);
                    }
                    if ui.button("Choose a folder").clicked()
                        && let Some(dir) = rfd::FileDialog::new().pick_folder()
                    {
                        self.start_scan("Folder scan", vec![dir], false, true);
                    }
                });
            });
            if let Some(scan) = self.scan.clone() {
                self.scan_status(ui, &scan);
            }
        });

        card(ui, |ui| {
            ui.label(RichText::new("Detection").size(18.0).strong());
            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(self.detection_rules_summary());
                    if ui.button("Update now").clicked() {
                        self.start("Updating detection rules and web lists", |_| update::run());
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    if self.clam {
                        ui.label("ClamAV engine installed");
                    } else {
                        ui.label("ClamAV adds millions of signatures. It uses over 1 GB of memory.");
                        if ui.button("Add ClamAV").clicked() {
                            self.start("Adding ClamAV", |s| {
                                clam::install(&|t| *s.task.lock().unwrap() = Some(t.into())).map(|_| "ClamAV is ready".into())
                            });
                        }
                    }
                });
            });
        });
    }

    fn web_shield_card_status(&self) -> (Color32, String) {
        let probed = self.shared.web_status.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some((health, text)) = probed {
            return (web_health_color(health), text);
        }
        if !self.status_loaded {
            return (SOFT, "Checking Web Shield status...".into());
        }
        if !self.web_enabled {
            return (
                SOFT,
                format!("Off (command-line URL warnings only, {} domains loaded)", self.domain_count),
            );
        }
        match self.web_health {
            Some(web::Health::Active) => (
                SAFE,
                format!(
                    "Web Shield is active: blocking listed domains on {} ({} domains loaded locally).",
                    web::LISTEN_IP, self.domain_count
                ),
            ),
            Some(web::Health::NoDomains) => (
                WARN,
                format!(
                    "Web Shield is degraded: it answers on {}, but its domain list is empty, so nothing is blocked.",
                    web::LISTEN_IP
                ),
            ),
            Some(web::Health::Down) => (
                WARN,
                format!(
                    "Web Shield is degraded: configured on, but nothing answers on {}. Press Check health to re-probe.",
                    web::LISTEN_IP
                ),
            ),
            Some(web::Health::Disabled) => (
                SOFT,
                format!("Off (command-line URL warnings only, {} domains loaded)", self.domain_count),
            ),
            None => (
                INK,
                format!(
                    "Configured on ({} domains loaded; press Check health to probe {})",
                    self.domain_count, web::LISTEN_IP
                ),
            ),
        }
    }

    fn shields_page(&mut self, ui: &mut Ui) {
        let busy = self.busy();

        card(ui, |ui| {
            ui.label(RichText::new("Tamper-Resistant Windows Service").size(18.0).strong());
            let (status_text, color) = match (self.service_installed, self.service_running) {
                (true, true) => (
                    "Running as SYSTEM. Non-admin malware cannot stop it. This user session cannot verify its SYSTEM rules or quarantine.",
                    INK,
                ),
                (true, false) => ("Installed, but currently stopped.", WARN),
                (false, _) => ("Not installed. Only the per-user guard is available.", SOFT),
            };
            ui.label(RichText::new(status_text).color(color));
            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if !self.service_installed {
                        if ui.add(primary("Install service (Admin)", SAFE)).clicked() {
                            self.start("Installing Holdfast service", |_| service::command("install-service", &[]));
                        }
                    } else {
                        if ui.button("Reinstall / update service").clicked() {
                            self.start("Updating Holdfast service", |_| service::command("install-service", &[]));
                        }
                        if ui.button("Remove service").on_hover_text(SERVICE_QUARANTINE_HINT).clicked() {
                            self.start("Removing Holdfast service", |_| {
                                service::command("uninstall-service", &[]).map(format_uninstall_service_message)
                            });
                        }
                    }
                });
            });
            if self.service_installed {
                ui.label(RichText::new(SERVICE_QUARANTINE_HINT).small().color(SOFT));
            }
        });

        card(ui, |ui| {
            ui.label(RichText::new("AMSI In-Memory Script Shield").size(18.0).strong());
            let amsi_text = if self.amsi_status.is_empty() { "Checking AMSI shield status..." } else { self.amsi_status.as_str() };
            ui.label(RichText::new(amsi_text).color(if self.amsi_installed { INK } else { SOFT }));
            ui.add_enabled_ui(!busy, |ui| {
                if self.amsi_installed {
                    if ui.button("Remove AMSI shield").clicked() {
                        self.start("Removing AMSI script shield", |_| amsi::uninstall());
                    }
                } else if ui.add(primary("Install AMSI shield (Admin)", SAFE)).clicked() {
                    self.start("Installing AMSI script shield", |_| amsi::install());
                }
            });
        });

        card(ui, |ui| {
            ui.label(RichText::new("Web & Phishing Shield (System-Wide DNS)").size(18.0).strong());
            let (color, desc) = self.web_shield_card_status();
            ui.label(RichText::new(desc).color(color));
            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if self.web_enabled {
                        if ui.button("Disable Web Shield").clicked() {
                            let shared = self.shared.clone();
                            self.start("Disabling Web Shield", move |_| {
                                let msg = web::disable()?;
                                let (h, status_text) = web::status_with_health();
                                *shared.web_status.lock().unwrap_or_else(|e| e.into_inner()) = Some((h, status_text));
                                Ok(msg)
                            });
                        }
                    } else if ui.add(primary("Enable Web Shield (Admin)", SAFE)).clicked() {
                        let shared = self.shared.clone();
                        self.start_with_level("Enabling Web Shield", move |_| {
                            let _ = web::enable()?;
                            let (h, status_text) = web::status_with_health();
                            *shared.web_status.lock().unwrap_or_else(|e| e.into_inner()) = Some((h, status_text.clone()));
                            let level = if h == web::Health::Active { MessageLevel::Success } else { MessageLevel::Warning };
                            Ok((level, status_text))
                        });
                    }
                    if ui.button("Check health").clicked() {
                        let shared = self.shared.clone();
                        self.start_with_level("Checking Web Shield listener", move |_| {
                            let (h, msg) = web::status_with_health();
                            *shared.web_status.lock().unwrap_or_else(|e| e.into_inner()) = Some((h, msg.clone()));
                            let level = match h {
                                web::Health::Active => MessageLevel::Success,
                                web::Health::NoDomains | web::Health::Down => MessageLevel::Warning,
                                web::Health::Disabled => MessageLevel::Success,
                            };
                            Ok((level, msg))
                        });
                    }
                });
            });
        });

        card(ui, |ui| {
            ui.label(RichText::new("Windows Firewall Blocks").size(18.0).strong());
            ui.label(RichText::new("Quarantined threats and ransomware suspects are blocked inbound and outbound.").color(SOFT));
            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Refresh blocked list").clicked() {
                        self.refresh_firewall();
                    }
                    if ui.button("Clear all Holdfast rules (Admin)").clicked() {
                        let shared = self.shared.clone();
                        self.start("Clearing firewall rules", move |_| {
                            let msg = firewall::clear_elevated()?;
                            *shared.firewall_apps.lock().unwrap() = Some(Ok(Vec::new()));
                            Ok(msg)
                        });
                    }
                });
            });
            let fw_state = self.shared.firewall_apps.lock().unwrap().clone();
            match fw_state {
                None => {
                    ui.label(RichText::new("Press Refresh blocked list to inspect active Holdfast rules.").small().color(SOFT));
                }
                Some(Err(e)) => {
                    ui.label(RichText::new(format!("Could not read firewall rules: {e}")).small().color(ALERT));
                }
                Some(Ok(apps)) if apps.is_empty() => {
                    ui.label(RichText::new("No programs are currently blocked.").small().color(SOFT));
                }
                Some(Ok(apps)) => {
                    for app in apps {
                        ui.separator();
                        ui.horizontal(|ui| {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.add_enabled_ui(!busy, |ui| {
                                    if ui.button("Unblock").clicked() {
                                        let target = PathBuf::from(&app);
                                        let shared = self.shared.clone();
                                        self.start("Removing firewall rule", move |_| {
                                            let msg = firewall::unblock_elevated(&target)?;
                                            *shared.firewall_apps.lock().unwrap() = Some(firewall::list());
                                            Ok(msg)
                                        });
                                    }
                                });
                                ui.add(egui::Label::new(RichText::new(&app).small()).truncate());
                            });
                        });
                    }
                }
            }
        });

        card(ui, |ui| {
            ui.label(RichText::new("Ransomware Rollback (Volume Shadow Copies)").size(18.0).strong());
            ui.label(RichText::new("Take clean snapshots and restore encrypted folders safely. Holdfast also blocks shadow-copy wipe commands.").color(SOFT));
            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.add(primary("Create C:\\ snapshot (Admin)", SAFE)).clicked() {
                        let shared = self.shared.clone();
                        self.start("Creating Volume Shadow Copy snapshot", move |_| {
                            let msg = rollback::create_snapshot("C:\\")?;
                            if let Ok(snaps) = rollback::list() {
                                *shared.snapshots.lock().unwrap() = Some(Ok(snaps));
                            }
                            Ok(msg)
                        });
                    }
                    if ui.button("List snapshots").clicked() {
                        self.refresh_snapshots();
                    }
                });
            });
            let snap_state = self.shared.snapshots.lock().unwrap().clone();
            match snap_state {
                None => {
                    ui.label(RichText::new("Press List snapshots to check available restore points (listing may require admin).").small().color(SOFT));
                }
                Some(Err(e)) => {
                    ui.label(RichText::new(e).small().color(WARN));
                }
                Some(Ok(snaps)) if snaps.is_empty() => {
                    ui.label(RichText::new("No shadow copy snapshots exist yet.").small().color(SOFT));
                }
                Some(Ok(snaps)) => {
                    for snap in snaps {
                        ui.separator();
                        ui.horizontal(|ui| {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.add_enabled_ui(!busy, |ui| {
                                    if ui.button("Restore folder...").clicked()
                                        && let Some(dir) = rfd::FileDialog::new().pick_folder()
                                    {
                                        let s = snap.clone();
                                        self.start("Restoring folder from shadow copy", move |_| {
                                            let res = rollback::restore_snapshot(&s, &dir)?;
                                            let mut msg = format!(
                                                "Restored {} file(s) ({} unchanged, {} skipped) to {}",
                                                res.restored, res.unchanged, res.skipped, dir.display()
                                            );
                                            if !res.errors.is_empty() {
                                                msg += &format!(" ({} error(s))", res.errors.len());
                                            }
                                            if res.errors.is_empty() { Ok(msg) } else { Err(msg) }
                                        });
                                    }
                                });
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(format!("{}  {}", snap.volume, snap.created)).strong());
                                    ui.label(RichText::new(&snap.id).small().color(SOFT));
                                });
                            });
                        });
                    }
                }
            }
        });

        card(ui, |ui| {
            ui.label(RichText::new("Stage 3 Kernel Minifilter").size(18.0).strong());
            let driver_text = if self.driver_status.is_empty() { "Checking kernel minifilter status..." } else { self.driver_status.as_str() };
            ui.label(RichText::new(driver_text).color(if self.driver_installed { INK } else { SOFT }));
        });
    }

    fn vpn_page(&mut self, ui: &mut Ui) {
        let busy = self.busy();
        card(ui, |ui| {
            let (color, title, detail) = self.vpn_status_banner();
            ui.label(RichText::new(title).size(24.0).strong().color(color));
            ui.label(RichText::new(detail).color(SOFT));
            ui.add_space(6.0);
            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.button("Import .conf file (Admin)").clicked()
                        && let Some(file) = rfd::FileDialog::new().add_filter("WireGuard config", &["conf"]).pick_file()
                    {
                        self.start("Importing WireGuard configuration", move |_| vpn::import_file(&file));
                    }
                    if self.status_loaded {
                        if self.vpn.running {
                            if ui.add(primary("Disconnect", ALERT)).clicked() {
                                self.start("Disconnecting VPN", |_| vpn::disconnect_now());
                            }
                        } else if self.vpn.imported
                            && self.vpn.client_installed
                            && ui.add(primary("Connect", SAFE)).clicked()
                        {
                            self.start("Connecting VPN", |_| vpn::connect_now());
                        }
                    }
                });
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new("Holdfast drives the official WireGuard for Windows client. Import a .conf file from your VPN provider or your own server.")
                    .small()
                    .color(SOFT),
            );
        });
    }

    fn lock_vault_now(&mut self) {
        self.shared.clipboard.clear_now();
        if let Ok(mut slot) = self.shared.vault.lock() {
            slot.generation = slot.generation.wrapping_add(1);
            slot.unlocked = None;
        }
        wipe_str(&mut self.vault_pass);
        wipe_str(&mut self.vault_confirm);
        wipe_str(&mut self.new_pass);
        wipe_str(&mut self.new_notes);
        wipe_str(&mut self.generated);
        self.new_title.clear();
        self.new_user.clear();
        self.new_url.clear();
        self.revealed.clear();
        self.confirm_vault_delete = None;
        self.shared.clear_vault_draft.store(false, Ordering::Relaxed);
    }

    fn copy_secret_to_clipboard(&self, secret: &str, label: &str) {
        match self.shared.clipboard.copy_secret(secret) {
            Ok(_) => self.set_message(
                MessageLevel::Success,
                format!("{label} copied privately (excluded from clipboard history; clears in {} s if unchanged).", CLIPBOARD_SECRET_TTL.as_secs()),
            ),
            Err(e) => self.set_message(
                MessageLevel::Error,
                format!("Could not copy {label} privately to clipboard: {e}"),
            ),
        }
    }

    fn vault_page(&mut self, ui: &mut Ui) {
        let busy = self.busy();
        if self.shared.clear_vault_draft.swap(false, Ordering::AcqRel) {
            self.new_title.clear();
            self.new_user.clear();
            wipe_str(&mut self.new_pass);
            self.new_url.clear();
            wipe_str(&mut self.new_notes);
        }
        let (vault_gen, is_unlocked) = match self.shared.vault.lock() {
            Ok(slot) => (slot.generation, slot.unlocked.is_some()),
            Err(_) => (0, false),
        };

        card(ui, |ui| {
            ui.label(RichText::new("Password Generator").size(18.0).strong());
            ui.horizontal_wrapped(|ui| {
                ui.add(egui::Slider::new(&mut self.gen_len, 12..=48).text("characters"));
                if ui.button("Generate").clicked() {
                    match vault::generate_password(self.gen_len) {
                        Ok(pw) => self.generated = pw,
                        Err(e) => self.set_message(MessageLevel::Error, e),
                    }
                }
                if !self.generated.is_empty() {
                    if ui.button("Copy").clicked() {
                        self.copy_secret_to_clipboard(&self.generated, "Generated password");
                    }
                    ui.label(RichText::new(&self.generated).monospace());
                }
            });
        });

        match self.vault_view_state(is_unlocked) {
            VaultViewState::Checking => {
                card(ui, |ui| {
                    ui.label(RichText::new("Checking password vault status...").size(18.0).strong().color(SOFT));
                });
                return;
            }
            VaultViewState::Create => {
                card(ui, |ui| {
                    ui.label(RichText::new("Create Local Password Vault").size(18.0).strong());
                    ui.label(RichText::new("Encrypted locally with Windows CNG AES-256-GCM (PBKDF2-SHA256, 600,000 rounds). Nothing leaves this PC.").color(SOFT));
                    ui.horizontal(|ui| {
                        ui.label("Master passphrase (10+ chars):");
                        ui.add(egui::TextEdit::singleline(&mut self.vault_pass).password(true));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Confirm passphrase:");
                        ui.add(egui::TextEdit::singleline(&mut self.vault_confirm).password(true));
                    });
                    ui.add_enabled_ui(!busy, |ui| {
                        if ui.add(primary("Create vault", SAFE)).clicked() {
                            if self.vault_pass != self.vault_confirm {
                                self.set_message(MessageLevel::Error, "The two passphrases differ.");
                            } else {
                                let master = ZeroString(self.vault_pass.clone());
                                wipe_str(&mut self.vault_pass);
                                wipe_str(&mut self.vault_confirm);
                                let shared = self.shared.clone();
                                self.start("Creating encrypted vault", move |_| {
                                    vault::create(&master.0)?;
                                    if let Ok(mut slot) = shared.vault.lock()
                                        && slot.generation == vault_gen
                                    {
                                        slot.unlocked = Some(UnlockedVault { master, data: vault::VaultData::default() });
                                    }
                                    Ok("Password vault created and unlocked. Do not lose your master passphrase.".into())
                                });
                            }
                        }
                    });
                });
                return;
            }
            VaultViewState::Locked => {
                card(ui, |ui| {
                    ui.label(RichText::new("Unlock Password Vault").size(18.0).strong());
                    ui.horizontal(|ui| {
                        ui.label("Master passphrase:");
                        let resp = ui.add(egui::TextEdit::singleline(&mut self.vault_pass).password(true));
                        let enter = !busy && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        ui.add_enabled_ui(!busy, |ui| {
                            if ui.add(primary("Unlock", SAFE)).clicked() || (enter && !self.vault_pass.is_empty()) {
                                let master = ZeroString(self.vault_pass.clone());
                                wipe_str(&mut self.vault_pass);
                                let shared = self.shared.clone();
                                self.start("Unlocking password vault", move |_| {
                                    let data = vault::unlock(&master.0)?;
                                    let count = data.entries.len();
                                    if let Ok(mut slot) = shared.vault.lock()
                                        && slot.generation == vault_gen
                                    {
                                        slot.unlocked = Some(UnlockedVault { master, data });
                                    }
                                    Ok(format!("Vault unlocked ({count} entries)."))
                                });
                            }
                        });
                    });
                });
                return;
            }
            VaultViewState::Unlocked => {}
        }

        card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Vault is unlocked").size(18.0).strong().color(SAFE));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Lock vault").clicked() {
                        self.lock_vault_now();
                        self.set_message(MessageLevel::Success, "Vault locked.");
                    }
                });
            });
            ui.separator();
            ui.label(RichText::new("Add entry").strong());
            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Title:");
                    ui.text_edit_singleline(&mut self.new_title);
                    ui.label("Username:");
                    ui.text_edit_singleline(&mut self.new_user);
                });
                ui.horizontal(|ui| {
                    ui.label("Password:");
                    ui.add(egui::TextEdit::singleline(&mut self.new_pass).password(true));
                    if ui.button("Generate").clicked()
                        && let Ok(pw) = vault::generate_password(self.gen_len)
                    {
                        self.new_pass = pw;
                    }
                });
                ui.horizontal(|ui| {
                    ui.label("URL:");
                    ui.text_edit_singleline(&mut self.new_url);
                    ui.label("Notes:");
                    ui.text_edit_singleline(&mut self.new_notes);
                });
                if ui.add(primary("Save entry", SAFE)).clicked() {
                    if self.new_title.trim().is_empty() || self.new_pass.is_empty() {
                        self.set_message(MessageLevel::Error, "Title and password are required.");
                    } else if let Ok(id) = vault::new_id() {
                        let entry = vault::Entry {
                            id,
                            title: self.new_title.trim().to_owned(),
                            username: self.new_user.trim().to_owned(),
                            password: self.new_pass.clone(),
                            url: self.new_url.trim().to_owned(),
                            notes: self.new_notes.trim().to_owned(),
                            updated: store::now(),
                        };
                        let master = self.shared.vault.lock().ok().and_then(|s| s.unlocked.as_ref().map(|v| ZeroString(v.master.0.clone())));
                        if let Some(master) = master {
                            let shared = self.shared.clone();
                            self.start("Encrypting and saving vault", move |_| {
                                let title = entry.title.clone();
                                let fresh = vault::add_entry(&master.0, entry)?;
                                if let Ok(mut slot) = shared.vault.lock()
                                    && slot.generation == vault_gen
                                {
                                    slot.unlocked = Some(UnlockedVault { master, data: fresh });
                                    shared.clear_vault_draft.store(true, Ordering::Release);
                                }
                                Ok(format!("Saved {title} to vault."))
                            });
                        }
                    }
                }
            });
        });

        // Do not clone hidden passwords on every frame; only reveal/copy on demand.
        let snapshot: Vec<(String, String, String, String, String, Option<String>)> = self
            .shared
            .vault
            .lock()
            .ok()
            .and_then(|slot| {
                slot.unlocked.as_ref().map(|v| {
                    v.data
                        .entries
                        .iter()
                        .map(|e| {
                            let shown_pw = self.revealed.contains(&e.id).then(|| e.password.clone());
                            (e.id.clone(), e.title.clone(), e.username.clone(), e.url.clone(), e.notes.clone(), shown_pw)
                        })
                        .collect()
                })
            })
            .unwrap_or_default();

        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("Saved entries ({})", snapshot.len())).size(18.0).strong());
                ui.label("Search:");
                ui.text_edit_singleline(&mut self.vault_search);
            });
            let q = self.vault_search.trim().to_lowercase();
            let mut shown = 0;
            for (id, title, username, url, notes, revealed_pw) in snapshot {
                if !q.is_empty() && !title.to_lowercase().contains(&q) && !username.to_lowercase().contains(&q) && !url.to_lowercase().contains(&q) {
                    continue;
                }
                shown += 1;
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(&title).strong());
                    if !username.is_empty() {
                        ui.label(RichText::new(&username).color(SOFT));
                    }
                    if !url.is_empty() {
                        ui.label(RichText::new(&url).small().color(SOFT));
                    }
                });
                if !notes.is_empty() {
                    ui.label(RichText::new(&notes).small().color(SOFT));
                }
                ui.horizontal_wrapped(|ui| {
                    if let Some(mut pw) = revealed_pw {
                        ui.label(RichText::new(&pw).monospace());
                        wipe_str(&mut pw);
                        if ui.button("Hide").clicked() {
                            self.revealed.remove(&id);
                        }
                    } else if ui.button("Show password").clicked() {
                        self.revealed.insert(id.clone());
                    }
                    if ui.button("Copy password").clicked() {
                        let pw = self.shared.vault.lock().ok().and_then(|s| {
                            s.unlocked.as_ref()?.data.entries.iter().find(|e| e.id == id).map(|e| e.password.clone())
                        });
                        if let Some(mut pw) = pw {
                            self.copy_secret_to_clipboard(&pw, &format!("Password for {title}"));
                            wipe_str(&mut pw);
                        }
                    }
                    if !username.is_empty() && ui.button("Copy username").clicked() {
                        ui.ctx().copy_text(username.clone());
                        self.set_message(MessageLevel::Success, format!("Copied username for {title}."));
                    }
                    ui.add_enabled_ui(!busy, |ui| {
                        if self.confirm_vault_delete.as_deref() == Some(id.as_str()) {
                            if ui.add(primary("Confirm delete", ALERT)).clicked() {
                                self.confirm_vault_delete = None;
                                self.revealed.remove(&id);
                                let master = self.shared.vault.lock().ok().and_then(|s| s.unlocked.as_ref().map(|v| ZeroString(v.master.0.clone())));
                                if let Some(master) = master {
                                    let shared = self.shared.clone();
                                    let del_id = id.clone();
                                    let del_title = title.clone();
                                    self.start("Updating vault", move |_| {
                                        let fresh = vault::delete_entry(&master.0, &del_id)?;
                                        if let Ok(mut slot) = shared.vault.lock()
                                            && slot.generation == vault_gen
                                        {
                                            slot.unlocked = Some(UnlockedVault { master, data: fresh });
                                        }
                                        Ok(format!("Deleted {del_title} from vault."))
                                    });
                                }
                            }
                            if ui.button("Cancel").clicked() {
                                self.confirm_vault_delete = None;
                            }
                        } else if ui.button("Delete").clicked() {
                            self.confirm_vault_delete = Some(id.clone());
                        }
                    });
                });
            }
            if shown == 0 {
                ui.label(RichText::new("No matching entries.").small().color(SOFT));
            }
        });
    }

    fn privacy_page(&mut self, ui: &mut Ui) {
        let busy = self.busy();
        card(ui, |ui| {
            ui.label(RichText::new("Camera and Microphone").size(18.0).strong());
            ui.label(RichText::new("Apps that used your camera or microphone on this account, from Windows' own privacy records. Change access in Windows Settings > Privacy.").color(SOFT));
            ui.add_enabled_ui(!busy, |ui| {
                if ui.add(primary("Check camera and microphone", SAFE)).clicked() {
                    let shared = self.shared.clone();
                    self.start("Reading camera and microphone use", move |_| {
                        let res = privacy::access();
                        let text = res.as_ref().map(|f| format!("{} app(s) have used the camera or microphone", f.len())).map_err(Clone::clone);
                        *shared.access.lock().unwrap() = Some(res);
                        text
                    });
                }
            });
            match self.shared.access.lock().unwrap().as_ref() {
                None => {}
                Some(Err(e)) => {
                    ui.label(RichText::new(e).small().color(ALERT));
                }
                Some(Ok(found)) if found.is_empty() => {
                    ui.label(RichText::new("No app has used the camera or microphone on this account.").small().color(SOFT));
                }
                Some(Ok(found)) => {
                    for a in found {
                        ui.separator();
                        ui.horizontal_wrapped(|ui| {
                            let when = if a.in_use { RichText::new("in use now").strong().color(ALERT) } else { RichText::new(ago(a.last_used)).color(SOFT) };
                            ui.label(RichText::new(a.device).strong());
                            ui.label(when);
                            ui.label(RichText::new(&a.app).small());
                        });
                    }
                }
            }
        });

        card(ui, |ui| {
            ui.label(RichText::new("App Updates").size(18.0).strong());
            ui.label(RichText::new("Installed apps with a newer version available. Outdated apps are a common way in for attacks. Update them from each app or with winget.").color(SOFT));
            ui.add_enabled_ui(!busy, |ui| {
                if ui.add(primary("Check for outdated apps", SAFE)).clicked() {
                    let shared = self.shared.clone();
                    self.start("Asking winget for app updates", move |_| {
                        let res = privacy::updates();
                        let text = res.as_ref().map(|f| format!("{} app(s) have updates waiting", f.len())).map_err(Clone::clone);
                        *shared.updates.lock().unwrap() = Some(res);
                        text
                    });
                }
            });
            match self.shared.updates.lock().unwrap().as_ref() {
                None => {}
                Some(Err(e)) => {
                    ui.label(RichText::new(e).small().color(ALERT));
                }
                Some(Ok(found)) if found.is_empty() => {
                    ui.label(RichText::new("Every app winget knows about is up to date.").small().color(SAFE));
                }
                Some(Ok(found)) => {
                    for u in found {
                        ui.separator();
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(&u.name).strong());
                            ui.label(RichText::new(format!("{} -> {}", u.installed, u.available)).color(SOFT));
                            ui.label(RichText::new(&u.id).small().color(SOFT));
                        });
                    }
                }
            }
        });
    }

    fn optimize_page(&mut self, ui: &mut Ui) {
        let busy = self.busy();

        card(ui, |ui| {
            ui.label(RichText::new("Temporary File Cleanup").size(18.0).strong());
            ui.label(RichText::new("Scans %TEMP% and CrashDumps for files untouched for at least 24 hours. Skips symlinks and files in use.").color(SOFT));
            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if ui.add(primary("Scan temporary files", SAFE)).clicked() {
                        let shared = self.shared.clone();
                        self.start("Scanning old temporary files", move |_| {
                            let res = optimize::scan_junk();
                            *shared.junk.lock().unwrap() = Some(res.clone());
                            res.map(|r| format!("Up to {} file(s) ({}) can be cleaned", r.files, format_bytes(r.bytes)))
                        });
                    }
                    if ui.button("Clean old temporary files").clicked() {
                        let shared = self.shared.clone();
                        self.start("Cleaning old temporary files", move |_| {
                            let res = optimize::clean_junk()?;
                            *shared.junk.lock().unwrap() = Some(Ok(optimize::JunkReport::default()));
                            Ok(format!("Removed {} file(s) ({})", res.files, format_bytes(res.bytes)))
                        });
                    }
                });
            });
            match self.shared.junk.lock().unwrap().as_ref() {
                None => {}
                Some(Err(e)) => {
                    ui.label(RichText::new(e).small().color(ALERT));
                }
                Some(Ok(r)) => {
                    ui.label(RichText::new(format!("Last scan: up to {} file(s), {}", r.files, format_bytes(r.bytes))).small().color(SOFT));
                }
            }
        });

        card(ui, |ui| {
            ui.label(RichText::new("Startup Programs").size(18.0).strong());
            ui.label(RichText::new("Switch off user-scope sign-in programs reversibly. Holdfast keeps a backup so any change can be undone.").color(SOFT));
            ui.add_enabled_ui(!busy, |ui| {
                if ui.button("Refresh startup list").clicked() {
                    self.refresh_startup();
                }
            });
            if !self.status_loaded {
                ui.label(RichText::new("Checking...").small().color(SOFT));
            } else {
                let data: Option<Result<StartupSnapshot, String>> = self.startup.clone();
                match data {
                    None => {
                        ui.label(RichText::new("Press Refresh startup list to inspect sign-in programs.").small().color(SOFT));
                    }
                    Some(Err(e)) => {
                        ui.label(RichText::new(e).small().color(ALERT));
                    }
                    Some(Ok((active, disabled))) => {
                        for item in active {
                            ui.separator();
                            ui.horizontal(|ui| {
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    ui.add_enabled_ui(!busy && item.can_toggle, |ui| {
                                        if item.can_toggle && item.disabled_in_task_manager {
                                            if ui.button("Re-enable").clicked() {
                                                let target = item.name.clone();
                                                self.start("Re-enabling startup program", move |_| {
                                                    optimize::enable_user_startup(&target)?;
                                                    Ok(format!("Re-enabled {target}."))
                                                });
                                            }
                                        } else if item.can_toggle && ui.button("Disable").clicked() {
                                            let target = item.name.clone();
                                            self.start("Switching off startup program", move |_| {
                                                optimize::disable_user_startup(&target)?;
                                                Ok(format!("Switched off {target}."))
                                            });
                                        }
                                    });
                                    ui.vertical(|ui| {
                                        let heading = if item.disabled_in_task_manager {
                                            format!("{} ({}, disabled in Task Manager)", item.name, item.source)
                                        } else {
                                            format!("{} ({})", item.name, item.source)
                                        };
                                        let text = RichText::new(heading).strong();
                                        ui.label(if item.disabled_in_task_manager { text.color(WARN) } else { text });
                                        ui.add(egui::Label::new(RichText::new(&item.command).small().color(SOFT)).truncate());
                                    });
                                });
                            });
                        }
                        if !disabled.is_empty() {
                            ui.add_space(8.0);
                            ui.label(RichText::new("Switched off by Holdfast").strong().color(WARN));
                            for item in disabled {
                                ui.separator();
                                ui.horizontal(|ui| {
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        ui.add_enabled_ui(!busy, |ui| {
                                            if ui.button("Re-enable").clicked() {
                                                let target = item.name.clone();
                                                self.start("Re-enabling startup program", move |_| {
                                                    optimize::enable_user_startup(&target)?;
                                                    Ok(format!("Re-enabled {target}."))
                                                });
                                            }
                                        });
                                        ui.vertical(|ui| {
                                            ui.label(RichText::new(&item.name).strong());
                                            ui.add(egui::Label::new(RichText::new(&item.command).small().color(SOFT)).truncate());
                                        });
                                    });
                                });
                            }
                        }
                    }
                }
            }
        });
    }

    fn scan_status(&mut self, ui: &mut Ui, scan: &Arc<Scan>) {
        let p = &scan.progress;
        let result = scan.result.get();
        let done = result.is_some();
        let busy = self.busy();
        let checked = scan_checked_count(p);
        let findings = p.findings.lock().unwrap().clone();
        ui.separator();
        if let Some(summary) = result {
            let color = scan_result_color(summary, findings.len());
            ui.label(RichText::new(format!("{}: {}", scan.title, summary.headline())).strong().color(color));
            if summary.found > findings.len() {
                ui.label(format!("{} moved to quarantine", summary.found - findings.len()));
            }
            for gap in &summary.gaps {
                ui.label(RichText::new(*gap).color(WARN));
            }
            let reasons = p.reasons.lock().unwrap();
            for (path, why) in reasons.iter().take(3) {
                let detail = format!("{}: {why}", path.display());
                ui.add(egui::Label::new(RichText::new(&detail).small()).truncate()).on_hover_text(detail);
            }
            if reasons.len() > 3 {
                ui.label(format!("{} more unchecked items", reasons.len() - 3));
            }
        } else {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(format!("{checked} files checked"));
                if ui.button("Stop").clicked() {
                    p.cancel.store(true, Ordering::Relaxed);
                }
            });
            let current = p.current.lock().unwrap().display().to_string();
            ui.add(egui::Label::new(RichText::new(current).small().color(SOFT)).truncate());
        }
        if done {
            let mut line = format!("{checked} files checked");
            for (n, what) in [(p.incomplete.load(Ordering::Relaxed), "could not be fully checked"), (p.cloud_only.load(Ordering::Relaxed), "online-only files skipped")] {
                if n > 0 {
                    line += &format!(", {n} {what}");
                }
            }
            ui.label(RichText::new(line).small().color(SOFT));
        }
        let threats: Vec<Finding> = findings.iter().filter(|f| f.level == Level::Malicious).cloned().collect();
        if done && !threats.is_empty() && ui.add_enabled(!busy, primary("Quarantine all threats", ALERT)).clicked() {
            self.isolate(scan, &threats);
        }
        for f in &findings {
            ui.separator();
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if done && ui.add_enabled(!busy, egui::Button::new("Quarantine")).clicked() {
                        self.isolate(scan, std::slice::from_ref(f));
                    }
                    ui.with_layout(Layout::top_down(Align::Min), |ui| {
                        let (word, color) = if f.level == Level::Malicious { ("Threat", ALERT) } else { ("Suspicious", WARN) };
                        ui.add(egui::Label::new(RichText::new(format!("{word}: {}", f.threat)).color(color)).truncate());
                        ui.add(egui::Label::new(RichText::new(f.path.display().to_string()).small()).truncate());
                    });
                });
            });
        }
    }

    fn isolate(&mut self, scan: &Arc<Scan>, chosen: &[Finding]) {
        let (scan, chosen) = (scan.clone(), chosen.to_vec());
        // In the background, because the list of trusted files can take seconds to become readable.
        self.start("Moving to quarantine", move |_| {
            let trusted = crate::guard::trusted_files();
            let mut failed = Vec::new();
            for f in &chosen {
                match crate::quarantine_untrusted(f, &trusted) {
                    Ok(()) => {
                        store::log_event("blocked", format!("Quarantined {} ({})", f.path.display(), f.threat));
                        scan.progress.findings.lock().unwrap().retain(|x| x.path != f.path);
                    }
                    Err(e) => failed.push(format!("{}: {e}", f.path.display())),
                }
            }
            if failed.is_empty() { Ok(format!("{} moved to quarantine", chosen.len())) } else { Err(failed.join("\n")) }
        });
    }

    fn quarantine_page(&mut self, ui: &mut Ui) {
        if let Some(problem) = self.quarantine_incomplete_message() {
            card(ui, |ui| {
                ui.label(RichText::new("Quarantine listing is incomplete").strong().color(WARN));
                ui.add(egui::Label::new(RichText::new(problem).small().color(WARN)).wrap());
            });
        }
        card(ui, |ui| {
            if self.service_installed || self.service_running {
                ui.label(RichText::new("Windows Service Quarantine").strong());
            }
            ui.add(egui::Label::new(RichText::new(SERVICE_QUARANTINE_HINT).small().color(SOFT)).wrap());
        });
        if let Some(msg) = self.quarantine_empty_message() {
            card(ui, |ui| ui.label(msg));
        }
        for item in self.items.clone() {
            card(ui, |ui| {
                ui.label(RichText::new(&item.threat).strong());
                ui.add(egui::Label::new(RichText::new(item.path.display().to_string()).small()).wrap());
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(ago(item.time)).small().color(SOFT));
                    let mut result = None;
                    if self.confirm_delete.as_ref() == Some(&item.id) {
                        ui.label("Delete for good?");
                        if ui.add(primary("Delete", ALERT)).clicked() {
                            result = Some(quarantine::delete(&item).map(|_| "Deleted"));
                        }
                        if ui.button("Keep").clicked() {
                            self.confirm_delete = None;
                        }
                    } else {
                        if ui.button("Restore and trust").clicked() {
                            result = Some(quarantine::restore(&item).map(|_| "Restored. Holdfast will trust this file."));
                        }
                        if ui.button("Delete").clicked() {
                            self.confirm_delete = Some(item.id.clone());
                        }
                    }
                    if let Some(r) = result {
                        *self.shared.message.lock().unwrap() = Some(match r {
                            Ok(s) => (MessageLevel::Success, s.into()),
                            Err(e) => (MessageLevel::Error, e.to_string()),
                        });
                        self.invalidate_status();
                    }
                });
            });
        }
    }

    fn activity(&mut self, ui: &mut Ui) {
        // Read fresh each time: the tray menu changes the pause too. The file is a few bytes.
        let saved = notifications::quiet();
        let mut q = saved.clone();
        card(ui, |ui| {
            ui.label(RichText::new("Alerts").size(18.0).strong());
            ui.label(RichText::new("Held alerts still appear below. Alerts that need you to act now, such as ransomware still running, always show.").color(SOFT));
            ui.checkbox(&mut q.when_busy, "Hold alerts while a game, video or presentation is full screen");
            let mut nightly = q.hours.is_some();
            ui.horizontal(|ui| {
                ui.checkbox(&mut nightly, "Quiet hours from");
                let (mut from, mut to) = q.hours.unwrap_or((22, 7));
                ui.add_enabled(nightly, egui::DragValue::new(&mut from).range(0..=23).suffix(":00"));
                ui.label("to");
                ui.add_enabled(nightly, egui::DragValue::new(&mut to).range(0..=23).suffix(":00"));
                q.hours = nightly.then_some((from, to));
            });
            let paused = q.paused_until > store::now();
            if paused {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("Alerts paused for {} more min", (q.paused_until - store::now()).div_ceil(60))).color(WARN));
                    if ui.button("Resume alerts").clicked() {
                        q.paused_until = 0;
                    }
                });
            } else if ui.button("Pause alerts for 1 hour").clicked() {
                q.paused_until = store::now() + 3600;
            }
        });
        if q != saved {
            match notifications::set_quiet(&q) {
                Ok(()) => {}
                Err(e) => *self.shared.message.lock().unwrap() = Some((MessageLevel::Error, format!("Alert settings could not be saved: {e}"))),
            }
        }
        ui.horizontal_wrapped(|ui| {
            for (f, label) in [
                (ActivityFilter::All, "All"),
                (ActivityFilter::Blocked, "Blocked"),
                (ActivityFilter::Warning, "Warnings"),
                (ActivityFilter::Info, "Info"),
            ] {
                let on = self.filter == f;
                let text = RichText::new(label).color(if on { SAFE } else { SOFT });
                if ui.add(egui::Button::new(if on { text.strong() } else { text })).clicked() {
                    self.filter = f;
                }
            }
        });
        card(ui, |ui| {
            if !self.status_loaded {
                ui.label(RichText::new("Checking...").color(SOFT));
                return;
            }
            let mut shown = 0;
            for e in &self.events {
                let matches = match self.filter {
                    ActivityFilter::All => true,
                    ActivityFilter::Blocked => e.kind == "blocked",
                    ActivityFilter::Warning => e.kind == "warning",
                    ActivityFilter::Info => e.kind != "blocked" && e.kind != "warning",
                };
                if !matches {
                    continue;
                }
                shown += 1;
                let (word, color) = event_badge(&e.kind);
                ui.label(RichText::new(format!("{word}, {}", ago(e.time))).small().color(color));
                ui.add(egui::Label::new(&e.text).wrap());
                ui.add_space(6.0);
            }
            if shown == 0 {
                ui.label("Nothing matching this filter yet.");
            }
        });
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        self.refresh(ui.ctx());
        if self.shared.quit.load(Ordering::Relaxed) {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
        ui.ctx().request_repaint_after(Duration::from_millis(if self.busy() { 150 } else { 1000 }));
        egui::CentralPanel::default().frame(egui::Frame::new().fill(PAPER).inner_margin(Margin::same(24))).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                if let Some(logo) = &self.logo {
                    ui.image((logo.id(), egui::vec2(30.0, 30.0)));
                }
                ui.label(RichText::new("Holdfast").size(20.0).strong());
                ui.add_space(4.0);
                let kept = self.quarantine_tab_label();
                for (page, name) in [
                    (Page::Home, "Home"),
                    (Page::Dashboard, "Dashboard"),
                    (Page::Shields, "Shields"),
                    (Page::Vpn, "VPN"),
                    (Page::Vault, "Vault"),
                    (Page::Optimize, "Optimize"),
                    (Page::Privacy, "Privacy"),
                    (Page::Quarantine, kept.as_str()),
                    (Page::Activity, "Activity"),
                ] {
                    let on = self.page == page;
                    let text = RichText::new(name).color(if on { SAFE } else { SOFT });
                    let text = if on { text.strong().underline() } else { text };
                    if ui.add(egui::Button::new(text).frame(false)).clicked() {
                        self.page = page;
                    }
                }
            });
            ui.add_space(8.0);
            if let Some(task) = self.shared.task.lock().unwrap().as_ref() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(task);
                });
            }
            if let Some((level, text)) = self.shared.message.lock().unwrap().as_ref().filter(|m| !m.1.is_empty()) {
                ui.label(RichText::new(text).color(level.color()));
            }
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| match self.page {
                Page::Home => self.home(ui),
                Page::Dashboard => self.dashboard_page(ui),
                Page::Shields => self.shields_page(ui),
                Page::Vpn => self.vpn_page(ui),
                Page::Vault => self.vault_page(ui),
                Page::Optimize => self.optimize_page(ui),
                Page::Privacy => self.privacy_page(ui),
                Page::Quarantine => self.quarantine_page(ui),
                Page::Activity => self.activity(ui),
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn periodic_refresh_runs_off_ui_thread_without_blocking() {
        let mut app = App::new(Page::Home);
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();

        let hash = [1u8; 32];
        let mut q_item: quarantine::Item = serde_json::from_value(serde_json::json!({
            "path": r"C:\Temp\bad.bin",
            "threat": "TestThreat",
            "sha256": hash,
            "time": 42
        }))
        .unwrap();
        q_item.id = "q1".into();

        // Spawn a refresh whose collector blocks until the test releases it.
        // If refresh_with executed synchronously on the UI thread, this call would block instead of returning immediately.
        let began = Instant::now();
        let launched = app.refresh_with(None, move |_, _| {
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            StatusSnapshot {
                protected: true,
                vpn: vpn::VpnView {
                    client_installed: true,
                    imported: true,
                    running: true,
                    health: vpn::VpnHealth::Active,
                    summary: "Connected".into(),
                },
                vault_exists: true,
                events: vec![store::Event { time: 42, kind: "info".into(), text: "background event".into() }],
                items: vec![q_item],
                ..Default::default()
            }
        });
        assert!(launched);
        assert!(began.elapsed() < Duration::from_millis(200), "refresh blocked the UI thread");

        // Wait until the worker is actually inside the blocking collector.
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();

        // Overlapping refresh requests while in flight do not block or spawn duplicate workers.
        app.invalidate_status();
        let overlap_ran = Arc::new(AtomicBool::new(false));
        let overlap_flag = overlap_ran.clone();
        assert!(!app.refresh_with(None, move |_, _| {
            overlap_flag.store(true, Ordering::SeqCst);
            StatusSnapshot::default()
        }));
        assert!(!overlap_ran.load(Ordering::SeqCst));

        // Release the invalidated worker and wait for it to finish; its stale snapshot must be rejected.
        release_tx.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while app.shared.refresh_in_flight.load(Ordering::Acquire) {
            assert!(Instant::now() < deadline, "background worker never finished");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!app.drain_status(), "invalidated snapshot must be rejected");
        assert!(!app.protected);
        assert!(!app.vault_exists);
        assert!(app.items.is_empty());

        // A fresh refresh after invalidation runs and its current snapshot is applied.
        let mut q_item2: quarantine::Item = serde_json::from_value(serde_json::json!({
            "path": r"C:\Temp\bad.bin",
            "threat": "TestThreat",
            "sha256": hash,
            "time": 42
        }))
        .unwrap();
        q_item2.id = "q1".into();
        assert!(app.refresh_with(None, move |_, _| {
            StatusSnapshot {
                protected: true,
                vpn: vpn::VpnView {
                    client_installed: true,
                    imported: true,
                    running: true,
                    health: vpn::VpnHealth::Active,
                    summary: "Connected".into(),
                },
                vault_exists: true,
                events: vec![store::Event { time: 42, kind: "info".into(), text: "background event".into() }],
                items: vec![q_item2],
                ..Default::default()
            }
        }));
        let deadline = Instant::now() + Duration::from_secs(2);
        while !app.drain_status() {
            assert!(Instant::now() < deadline, "fresh background snapshot never arrived");
            std::thread::sleep(Duration::from_millis(10));
        }

        assert!(app.protected);
        assert!(app.vpn.running);
        assert_eq!(app.vpn.summary, "Connected");
        assert!(app.vault_exists);
        assert_eq!(app.items.len(), 1);
        assert_eq!(app.items[0].id, "q1");
        assert_eq!(app.events.len(), 1);
        assert_eq!(app.events[0].text, "background event");
    }

    #[test]
    fn stale_status_snapshot_is_skipped_by_drain_status() {
        let mut app = App::new(Page::Home);
        app.shared.status_generation.store(5, Ordering::Release);
        *app.shared.status.lock().unwrap() = Some(StatusSnapshot {
            generation: 4,
            protected: true,
            vault_exists: true,
            ..Default::default()
        });
        assert!(!app.drain_status(), "stale snapshot must be skipped");
        assert!(!app.protected);
        assert!(!app.vault_exists);

        *app.shared.status.lock().unwrap() = Some(StatusSnapshot {
            generation: 5,
            protected: true,
            vault_exists: true,
            ..Default::default()
        });
        assert!(app.drain_status(), "current-generation snapshot must be applied");
        assert!(app.protected);
        assert!(app.vault_exists);
    }

    #[test]
    fn initial_ui_placeholders_do_not_present_unknown_state_as_fact() {
        let mut app = App::new(Page::Home);
        let (_, title, _) = app.home_protection_banner();
        assert!(title.contains("Checking..."), "expected Checking... placeholder, got {title}");
        assert_eq!(app.vault_view_state(false), VaultViewState::Checking);
        assert!(app.quarantine_tab_label().contains("Checking..."), "got {}", app.quarantine_tab_label());
        assert!(app.quarantine_empty_message().unwrap().contains("Checking..."));

        app.apply_snapshot(StatusSnapshot::default());
        let (_, title, _) = app.home_protection_banner();
        assert_eq!(title, "Protection is off");
        assert_eq!(app.vault_view_state(false), VaultViewState::Create);
        assert_eq!(app.quarantine_tab_label(), "Quarantine (0)");
        assert!(app.quarantine_empty_message().unwrap().starts_with("Quarantine is empty"));

        app.apply_snapshot(StatusSnapshot { vault_exists: true, ..Default::default() });
        assert_eq!(app.vault_view_state(false), VaultViewState::Locked);
        assert_eq!(app.vault_view_state(true), VaultViewState::Unlocked);
    }

    #[test]
    fn vault_lock_generation_guard_rejects_stale_unlock_results() {
        let mut app = App::new(Page::Vault);
        let stale_gen = app.shared.vault.lock().unwrap().generation;
        app.lock_vault_now();
        let slot = app.shared.vault.lock().unwrap();
        assert_ne!(slot.generation, stale_gen);
        assert!(slot.unlocked.is_none());
    }

    fn make_quarantine_item(id: &str, path: &str, threat: &str, time: u64) -> quarantine::Item {
        let hash = [1u8; 32];
        let mut item: quarantine::Item = serde_json::from_value(serde_json::json!({
            "path": path,
            "threat": threat,
            "sha256": hash,
            "time": time
        }))
        .unwrap();
        item.id = id.into();
        item
    }

    #[test]
    fn dashboard_placeholders_do_not_present_unknown_state_as_fact_before_first_snapshot() {
        let mut app = App::new(Page::Dashboard);
        let initial = app.dashboard_overview();

        assert!(initial.protection_title.contains("Checking..."), "got {}", initial.protection_title);
        assert!(initial.last_scan_title.contains("Checking..."), "got {}", initial.last_scan_title);
        assert!(initial.quarantine_title.contains("Checking..."), "got {}", initial.quarantine_title);
        assert!(initial.vpn_title.contains("Checking..."), "got {}", initial.vpn_title);
        assert_eq!(initial.vault_state, VaultViewState::Checking);
        assert!(initial.vault_title.contains("Checking..."), "got {}", initial.vault_title);
        assert!(initial.startup_title.contains("Checking..."), "got {}", initial.startup_title);
        assert!(initial.recent_events.is_none(), "recent events must wait for first snapshot");

        let events = vec![
            store::Event { time: 200, kind: "warning".into(), text: "Quick scan: 1 item found".into() },
            store::Event { time: 190, kind: "blocked".into(), text: "Quarantined newer.exe".into() },
            store::Event { time: 180, kind: "info".into(), text: "Event 3".into() },
            store::Event { time: 170, kind: "info".into(), text: "Event 4".into() },
            store::Event { time: 160, kind: "info".into(), text: "Event 5".into() },
            store::Event { time: 150, kind: "info".into(), text: "Event 6".into() },
        ];
        let snap = StatusSnapshot {
            generation: 1,
            protected: true,
            rules: true,
            vpn: vpn::VpnView {
                client_installed: true,
                imported: true,
                running: true,
                health: vpn::VpnHealth::Active,
                summary: "Connected via holdfast".into(),
            },
            vault_exists: true,
            items: vec![
                make_quarantine_item("q-old", r"C:\Temp\old.bin", "OldThreat", 100),
                make_quarantine_item("q-new", r"C:\Temp\new.bin", "NewThreat", 250),
            ],
            events,
            startup: Some(Ok((
                vec![
                    optimize::StartupItem {
                        name: "Updater".into(),
                        command: "updater.exe".into(),
                        source: "this user",
                        can_toggle: true,
                        disabled_in_task_manager: false,
                    },
                    optimize::StartupItem {
                        name: "Helper".into(),
                        command: "helper.exe".into(),
                        source: "this user",
                        can_toggle: true,
                        disabled_in_task_manager: true,
                    },
                ],
                vec![optimize::DisabledItem {
                    name: "PausedApp".into(),
                    command: "paused.exe".into(),
                    expand: false,
                }],
            ))),
            ..Default::default()
        };
        app.shared.status_generation.store(1, Ordering::Release);
        *app.shared.status.lock().unwrap() = Some(snap);
        assert!(app.drain_status());

        let loaded = app.dashboard_overview();
        assert_eq!(loaded.protection_title, "Background guard is running");
        assert_eq!(loaded.last_scan_title, "Quick scan: 1 item found");
        assert_eq!(loaded.quarantine_title, "2 quarantined items");
        assert!(loaded.quarantine_detail.contains("NewThreat"), "expected newest item, got {}", loaded.quarantine_detail);
        assert_eq!(loaded.vpn_title, "VPN is active");
        assert_eq!(loaded.vpn_color, SAFE);
        assert_eq!(loaded.vpn_detail, "Connected via holdfast");
        assert_eq!(loaded.vault_state, VaultViewState::Locked);
        assert_eq!(loaded.vault_title, "Locked");
        assert_eq!(loaded.startup_title, "1 active startup item");
        assert!(loaded.startup_detail.contains("1 disabled in Task Manager"), "got {}", loaded.startup_detail);
        assert!(loaded.startup_detail.contains("1 switched off by Holdfast"), "got {}", loaded.startup_detail);
        assert_eq!(loaded.recent_events.as_ref().map(Vec::len), Some(DASHBOARD_RECENT_EVENTS));

        // Unlock vault and verify Dashboard reflects Unlocked state via vault_view_state.
        app.shared.vault.lock().unwrap().unlocked = Some(UnlockedVault {
            master: ZeroString("test-passphrase".into()),
            data: vault::VaultData {
                entries: vec![vault::Entry {
                    id: "e1".into(),
                    title: "Example".into(),
                    username: "user".into(),
                    password: "secret".into(),
                    url: String::new(),
                    notes: String::new(),
                    updated: 1,
                }],
            },
        });
        let unlocked = app.dashboard_overview();
        assert_eq!(unlocked.vault_state, VaultViewState::Unlocked);
        assert_eq!(unlocked.vault_title, "Unlocked");
        assert_eq!(unlocked.vault_detail, "1 saved entry");

        // An in-session completed scan takes precedence over older scan history events and never shows incomplete as SAFE.
        let scan = Arc::new(Scan { title: "Full scan", progress: Progress::default(), result: OnceLock::new() });
        scan.progress.scanned.store(12, Ordering::Relaxed);
        let _ = scan.result.set(scan::Summary { found: 0, gaps: vec!["Stopped early."] });
        app.scan = Some(scan);
        let with_scan = app.dashboard_overview();
        assert_eq!(with_scan.last_scan_title, "Full scan: Scan incomplete");
        assert_eq!(with_scan.last_scan_color, WARN);
        assert!(with_scan.last_scan_detail.contains("12 files checked"));
    }

    #[test]
    fn stale_snapshot_cannot_leak_into_dashboard() {
        let mut app = App::new(Page::Dashboard);
        app.shared.status_generation.store(5, Ordering::Release);

        // Stale generation-4 snapshot before any valid load must be rejected; dashboard stays in Checking... state.
        *app.shared.status.lock().unwrap() = Some(StatusSnapshot {
            generation: 4,
            protected: true,
            rules: true,
            vpn: vpn::VpnView {
                client_installed: true,
                imported: true,
                running: true,
                health: vpn::VpnHealth::Active,
                summary: "Stale VPN".into(),
            },
            vault_exists: true,
            items: vec![make_quarantine_item("q-stale", r"C:\Temp\stale.bin", "StaleThreat", 50)],
            events: vec![store::Event { time: 50, kind: "warning".into(), text: "Quick scan: Stale scan".into() }],
            startup: Some(Ok((
                vec![optimize::StartupItem {
                    name: "StaleApp".into(),
                    command: "stale.exe".into(),
                    source: "this user",
                    can_toggle: true,
                    disabled_in_task_manager: false,
                }],
                vec![],
            ))),
            ..Default::default()
        });
        assert!(!app.drain_status(), "stale pre-load snapshot must be rejected");
        let still_loading = app.dashboard_overview();
        assert!(still_loading.protection_title.contains("Checking..."));
        assert!(still_loading.last_scan_title.contains("Checking..."));
        assert!(still_loading.quarantine_title.contains("Checking..."));
        assert!(still_loading.vpn_title.contains("Checking..."));
        assert_eq!(still_loading.vault_state, VaultViewState::Checking);
        assert!(still_loading.startup_title.contains("Checking..."));
        assert!(still_loading.recent_events.is_none());

        // Apply valid generation-5 snapshot.
        *app.shared.status.lock().unwrap() = Some(StatusSnapshot {
            generation: 5,
            protected: true,
            rules: true,
            vpn: vpn::VpnView {
                client_installed: true,
                imported: true,
                running: true,
                health: vpn::VpnHealth::Active,
                summary: "Tunnel A".into(),
            },
            vault_exists: true,
            items: vec![make_quarantine_item("q-5", r"C:\Temp\fresh.bin", "FreshThreat", 100)],
            events: vec![store::Event { time: 100, kind: "info".into(), text: "Quick scan: No threats found".into() }],
            startup: Some(Ok((
                vec![optimize::StartupItem {
                    name: "AppA".into(),
                    command: "appa.exe".into(),
                    source: "this user",
                    can_toggle: true,
                    disabled_in_task_manager: false,
                }],
                vec![],
            ))),
            ..Default::default()
        });
        assert!(app.drain_status(), "generation-5 snapshot must be applied");

        // Invalidate status (bumps generation to 6); a late generation-5 snapshot must not overwrite dashboard state.
        app.invalidate_status();
        *app.shared.status.lock().unwrap() = Some(StatusSnapshot {
            generation: 5,
            protected: false,
            rules: false,
            vpn: vpn::VpnView {
                client_installed: true,
                imported: true,
                running: false,
                health: vpn::VpnHealth::Configured,
                summary: "Stale Disconnected".into(),
            },
            vault_exists: false,
            items: vec![
                make_quarantine_item("q-old1", r"C:\Temp\a.bin", "LeakedThreatA", 200),
                make_quarantine_item("q-old2", r"C:\Temp\b.bin", "LeakedThreatB", 210),
            ],
            events: vec![store::Event { time: 210, kind: "warning".into(), text: "Full scan: 2 items found".into() }],
            startup: Some(Ok((vec![], vec![]))),
            ..Default::default()
        });
        assert!(!app.drain_status(), "invalidated generation-5 snapshot must be rejected");
        let after_stale = app.dashboard_overview();
        assert_eq!(after_stale.protection_title, "Background guard is running");
        assert_eq!(after_stale.last_scan_title, "Quick scan: No threats found");
        assert_eq!(after_stale.quarantine_title, "1 quarantined item");
        assert!(after_stale.quarantine_detail.contains("FreshThreat"));
        assert_eq!(after_stale.vpn_title, "VPN is active");
        assert_eq!(after_stale.vpn_detail, "Tunnel A");
        assert_eq!(after_stale.vault_state, VaultViewState::Locked);
        assert_eq!(after_stale.startup_title, "1 active startup item");
        assert_eq!(after_stale.recent_events.as_ref().unwrap()[0].text, "Quick scan: No threats found");

        // Fresh generation-6 snapshot updates the dashboard.
        *app.shared.status.lock().unwrap() = Some(StatusSnapshot {
            generation: 6,
            protected: false,
            service_running: true,
            rules: true,
            vpn: vpn::VpnView {
                client_installed: true,
                imported: true,
                running: false,
                health: vpn::VpnHealth::Configured,
                summary: "Disconnected cleanly".into(),
            },
            vault_exists: false,
            items: vec![],
            events: vec![store::Event { time: 300, kind: "info".into(), text: "Full scan: No threats found".into() }],
            startup: Some(Ok((vec![], vec![]))),
            ..Default::default()
        });
        assert!(app.drain_status(), "generation-6 snapshot must be applied");
        let after_fresh = app.dashboard_overview();
        assert_eq!(after_fresh.protection_title, "Windows service is running");
        assert_eq!(after_fresh.last_scan_title, "Full scan: No threats found");
        assert_eq!(after_fresh.quarantine_title, "0 items");
        assert_eq!(after_fresh.vpn_title, "VPN is disconnected");
        assert_eq!(after_fresh.vpn_detail, "Disconnected cleanly");
        assert_eq!(after_fresh.vault_state, VaultViewState::Create);
        assert_eq!(after_fresh.startup_title, "0 active startup items");
    }

    #[test]
    fn dashboard_pills_distinguish_states_and_reserve_green_for_active() {
        let mut app = App::new(Page::Dashboard);
        // Registration, configuration, and unverified service states must NEVER turn green (SAFE).
        app.apply_snapshot(StatusSnapshot {
            service_installed: true,
            service_running: true,
            amsi_installed: true,
            driver_installed: true,
            web_enabled: true,
            web_health: None,
            vpn: vpn::VpnView {
                client_installed: true,
                imported: true,
                running: true,
                health: vpn::VpnHealth::RunningUnverified,
                summary: "Running unverified".into(),
            },
            ..Default::default()
        });
        let pills = app.shield_pill_states();
        assert_eq!(pills[0].state, PillState::Installed);
        assert_eq!(pills[1].state, PillState::Installed);
        assert_eq!(pills[2].state, PillState::Configured);
        assert_eq!(pills[3].state, PillState::Configured);
        assert_eq!(pills[4].state, PillState::Installed);
        for p in pills {
            assert_ne!(p.state.style().0, SAFE, "pill {} must not be green without verified active health", p.label);
        }
        let (vpn_color, vpn_title, _) = app.vpn_status_banner();
        assert_ne!(vpn_color, SAFE, "unverified VPN service must not show green");
        assert!(vpn_title.contains("unverified"));

        // Degraded states show Degraded (WARN) and unavailable states show Unavailable (SOFT).
        app.apply_snapshot(StatusSnapshot {
            service_installed: true,
            service_running: false,
            amsi_installed: false,
            driver_installed: false,
            web_enabled: true,
            web_health: Some(web::Health::Down),
            vpn: vpn::VpnView {
                client_installed: true,
                imported: true,
                running: true,
                health: vpn::VpnHealth::NoHandshake,
                summary: "No handshake".into(),
            },
            ..Default::default()
        });
        let pills = app.shield_pill_states();
        assert_eq!(pills[0].state, PillState::Degraded);
        assert_eq!(pills[1].state, PillState::Unavailable);
        assert_eq!(pills[2].state, PillState::Degraded);
        assert_eq!(pills[3].state, PillState::Degraded);
        assert_eq!(pills[4].state, PillState::Unavailable);
        assert_eq!(app.vpn_status_banner().0, WARN);

        // Only genuinely confirmed Active Web Shield and Active VPN turn green (SAFE).
        app.apply_snapshot(StatusSnapshot {
            web_enabled: true,
            web_health: Some(web::Health::Active),
            vpn: vpn::VpnView {
                client_installed: true,
                imported: true,
                running: true,
                health: vpn::VpnHealth::Active,
                summary: "Server answered".into(),
            },
            ..Default::default()
        });
        let pills = app.shield_pill_states();
        assert_eq!(pills[2].state, PillState::Active);
        assert_eq!(pills[2].state.style().0, SAFE);
        assert_eq!(pills[3].state, PillState::Active);
        assert_eq!(pills[3].state.style().0, SAFE);
    }

    #[test]
    fn web_shield_no_domains_is_degraded_never_green() {
        let mut app = App::new(Page::Shields);
        app.apply_snapshot(StatusSnapshot {
            web_enabled: true,
            web_health: Some(web::Health::NoDomains),
            domain_count: 0,
            ..Default::default()
        });
        let pills = app.shield_pill_states();
        assert_eq!(pills[2].state, PillState::Degraded);
        assert_ne!(pills[2].state.style().0, SAFE);
        let (card_color, card_text) = app.web_shield_card_status();
        assert_eq!(card_color, WARN);
        assert!(card_text.contains("empty") || card_text.contains("degraded"));

        // Manual probe returning NoDomains also stays WARN, never SAFE.
        *app.shared.web_status.lock().unwrap() = Some((web::Health::NoDomains, "Web Shield is degraded: empty list".into()));
        let (probed_color, _) = app.web_shield_card_status();
        assert_eq!(probed_color, WARN);

        // Only Health::Active turns green.
        *app.shared.web_status.lock().unwrap() = Some((web::Health::Active, "Web Shield is active".into()));
        assert_eq!(app.web_shield_card_status().0, SAFE);
        assert_eq!(app.shield_pill_states()[2].state, PillState::Active);
    }

    #[test]
    fn service_quarantine_commands_are_surfaced_on_quarantine_and_uninstall() {
        assert!(SERVICE_QUARANTINE_HINT.contains("holdfast quarantine --service"));
        assert!(SERVICE_QUARANTINE_HINT.contains("holdfast restore --service"));
        let uninstall = format_uninstall_service_message("The Holdfast service was removed. Files it quarantined were kept.".into());
        assert!(uninstall.contains("holdfast quarantine --service"), "{uninstall}");
        assert!(uninstall.contains("holdfast restore --service"), "{uninstall}");
    }

    #[test]
    fn the_quarantine_button_leaves_files_in_place_without_the_list_of_trusted_files() {
        use std::os::windows::fs::OpenOptionsExt;
        const CHILD: &str = "HOLDFAST_UI_TRUST_TEST";
        // The data folder comes from the environment, which all tests share, so this one runs again as its own process.
        let Some(root) = std::env::var_os(CHILD).map(PathBuf::from) else {
            let root = std::env::temp_dir().join(format!("hf-ui-trust-{}", std::process::id()));
            std::fs::create_dir_all(&root).unwrap();
            let done = win::hidden(std::env::current_exe().unwrap())
                .args(["--exact", "ui::tests::the_quarantine_button_leaves_files_in_place_without_the_list_of_trusted_files"])
                .env(CHILD, &root).env("HOLDFAST_DATA", root.join("data"))
                .output().unwrap();
            std::fs::remove_dir_all(&root).unwrap();
            assert!(done.status.success(), "{}{}", String::from_utf8_lossy(&done.stdout), String::from_utf8_lossy(&done.stderr));
            return;
        };
        let path = root.join("sample.txt");
        std::fs::write(&path, "harmless").unwrap();
        let sha256 = <sha2::Sha256 as sha2::Digest>::digest(b"harmless").into();
        let found = Finding { path: path.clone(), threat: "Fixture".into(), level: Level::Malicious, sha256 };
        let scan = Arc::new(Scan { title: "Scan", progress: Progress::default(), result: OnceLock::new() });
        scan.progress.findings.lock().unwrap().push(found.clone());
        let mut app = App::new(Page::Home);
        // Whether the window stayed free while it worked, and what it said afterwards.
        let mut click = || {
            app.isolate(&scan, std::slice::from_ref(&found));
            let in_background = app.busy();
            let began = Instant::now();
            while app.busy() {
                assert!(began.elapsed() < Duration::from_secs(20), "never finished");
                std::thread::sleep(Duration::from_millis(20));
            }
            let (level, text) = app.shared.message.lock().unwrap().take().unwrap();
            (in_background, level, text)
        };
        let logged = || store::recent_events(100).iter().filter(|e| e.text.contains("Threat NOT removed")).count();

        store::add_hashes("allowed.txt", [sha256]).unwrap();
        let list = store::data_dir().join("allowed.txt");
        // Another program has it open and shares nothing.
        let held = std::fs::OpenOptions::new().read(true).share_mode(0).open(&list).unwrap();
        let (in_background, level, text) = click();
        assert!(path.exists(), "a trusted file was moved while the list was locked");
        assert!(in_background, "the window froze while waiting for the list");
        assert!(level == MessageLevel::Error && text.contains("could not be read"), "{text}");
        assert_eq!((logged(), scan.progress.findings.lock().unwrap().len()), (1, 1));
        // A short lock is waited for, so the list still counts.
        let unlock = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            drop(held);
        });
        let (_, level, text) = click();
        unlock.join().unwrap();
        assert!(path.exists() && level == MessageLevel::Error && text.contains("you trust this file"), "{text}");
        assert_eq!(logged(), 1, "the list could be read");
        std::fs::write(&list, b"\xff\xfe").unwrap();
        click();
        assert!(path.exists(), "damaged");
        assert_eq!((logged(), quarantine::list().len()), (2, 0));

        std::fs::remove_file(&list).unwrap();
        let (_, level, text) = click();
        assert!(!path.exists() && level == MessageLevel::Success, "a missing list trusts nothing: {text}");
        assert_eq!((quarantine::list().len(), scan.progress.findings.lock().unwrap().len()), (1, 0));
    }

    #[test]
    fn incomplete_quarantine_listing_is_never_shown_green_or_empty() {
        let mut app = App::new(Page::Dashboard);
        // Zero readable items + 2 unreadable items must NOT show green or "Quarantine is empty".
        app.apply_snapshot(StatusSnapshot {
            items: vec![],
            quarantine_unreadable: 2,
            quarantine_error: None,
            ..Default::default()
        });
        assert!(app.quarantine_incomplete());
        assert!(app.quarantine_empty_message().is_none(), "must not claim quarantine is empty");
        assert!(app.quarantine_tab_label().contains("2 unreadable"), "got {}", app.quarantine_tab_label());
        let (color, title, detail) = app.dashboard_quarantine();
        assert_ne!(color, SAFE, "incomplete quarantine must never be green");
        assert_eq!(color, WARN);
        assert!(title.contains("2 unreadable"), "{title}");
        assert!(detail.contains("2 quarantined items"), "{detail}");

        // Directory error with 0 readable items must also NOT show green or empty.
        app.apply_snapshot(StatusSnapshot {
            items: vec![],
            quarantine_unreadable: 0,
            quarantine_error: Some("access denied".into()),
            ..Default::default()
        });
        let (color, title, detail) = app.dashboard_quarantine();
        assert_eq!(color, WARN);
        assert_eq!(title, "Quarantine unreadable");
        assert!(detail.contains("access denied"), "{detail}");
        assert!(app.quarantine_tab_label().contains("incomplete"), "got {}", app.quarantine_tab_label());
        assert!(app.quarantine_empty_message().is_none());

        // Readable items alongside unreadable entries surface both counts.
        app.apply_snapshot(StatusSnapshot {
            items: vec![make_quarantine_item("q1", r"C:\Temp\a.bin", "ThreatA", 100)],
            quarantine_unreadable: 1,
            quarantine_error: None,
            ..Default::default()
        });
        let (color, title, detail) = app.dashboard_quarantine();
        assert_eq!(color, WARN);
        assert!(title.contains("1 item") && title.contains("1 unreadable"), "{title}");
        assert!(detail.contains("ThreatA") && detail.contains("1 quarantined item"), "{detail}");
    }

    #[derive(Default)]
    struct FakeClipboardState {
        seq: u32,
        content: Option<String>,
        writes: usize,
        clears: usize,
    }

    struct FakeClipboard(Mutex<FakeClipboardState>);

    impl FakeClipboard {
        fn new() -> Arc<Self> {
            Arc::new(Self(Mutex::new(FakeClipboardState::default())))
        }

        fn external_copy(&self, text: &str) {
            let mut s = self.0.lock().unwrap();
            s.seq += 1;
            s.content = Some(text.into());
        }
    }

    impl ClipboardBackend for FakeClipboard {
        fn write_private_secret(&self, secret: &str) -> io::Result<u32> {
            let mut s = self.0.lock().unwrap();
            s.seq += 1;
            s.writes += 1;
            s.content = Some(secret.into());
            Ok(s.seq)
        }

        fn clear_if_unchanged(&self, expected_seq: u32) -> io::Result<bool> {
            let mut s = self.0.lock().unwrap();
            if s.seq == expected_seq {
                s.seq += 1;
                s.clears += 1;
                s.content = None;
                Ok(true)
            } else {
                Ok(false)
            }
        }
    }

    #[test]
    fn private_clipboard_expires_unchanged_secret_and_preserves_changed_clipboard() {
        // Verify real Windows privacy format registration works on this host (read-only atom lookup).
        let (exclude_fmt, history_fmt, cloud_fmt) = register_privacy_formats().unwrap();
        assert!(exclude_fmt >= 0xC000 && history_fmt >= 0xC000 && cloud_fmt >= 0xC000);
        assert!(exclude_fmt != history_fmt && history_fmt != cloud_fmt);

        // Verify the private clipboard payload includes CF_UNICODETEXT (null-terminated UTF-16LE) plus all 3 privacy formats.
        let entries = build_private_clipboard_entries("P@ss!", exclude_fmt, history_fmt, cloud_fmt);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].0, CF_UNICODETEXT);
        let expected_utf16: Vec<u8> = "P@ss!".encode_utf16().chain([0u16]).flat_map(u16::to_le_bytes).collect();
        assert_eq!(entries[0].1, expected_utf16);
        assert_eq!(entries[1], (exclude_fmt, 1u32.to_le_bytes().to_vec()));
        assert_eq!(entries[2], (history_fmt, 0u32.to_le_bytes().to_vec()));
        assert_eq!(entries[3], (cloud_fmt, 0u32.to_le_bytes().to_vec()));

        // Unchanged secret is cleared after TTL.
        let fake = FakeClipboard::new();
        let cb = SecretClipboard::default();
        cb.copy_secret_with(fake.clone(), "top-secret-1", Duration::from_millis(40)).unwrap();
        assert_eq!(fake.0.lock().unwrap().content.as_deref(), Some("top-secret-1"));
        let deadline = Instant::now() + Duration::from_secs(2);
        while fake.0.lock().unwrap().content.is_some() {
            assert!(Instant::now() < deadline, "unchanged secret was never cleared after timeout");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(fake.0.lock().unwrap().clears, 1);

        // If user copies something else before TTL expires, timer does NOT clear the new clipboard content.
        cb.copy_secret_with(fake.clone(), "top-secret-2", Duration::from_millis(60)).unwrap();
        fake.external_copy("user-copied-note");
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(fake.0.lock().unwrap().content.as_deref(), Some("user-copied-note"));
        assert_eq!(fake.0.lock().unwrap().clears, 1);

        // Manual clear_now (on vault lock / app exit) clears an unchanged secret immediately.
        cb.copy_secret_with(fake.clone(), "top-secret-3", Duration::from_secs(60)).unwrap();
        assert_eq!(fake.0.lock().unwrap().content.as_deref(), Some("top-secret-3"));
        cb.clear_now_with(&*fake);
        assert!(fake.0.lock().unwrap().content.is_none());
        assert_eq!(fake.0.lock().unwrap().clears, 2);
    }
}
