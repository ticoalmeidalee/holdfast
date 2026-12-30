//! The app window. Slow work runs on threads and hands results back through `Shared`.
use crate::engine::{Engine, Finding, Level};
use crate::scan::Progress;
use crate::{amsi, clam, driver, engine, firewall, guard, optimize, quarantine, rollback, scan, service, store, update, vault, vpn, web, win};
use eframe::egui::{self, Align, Color32, CornerRadius, Layout, Margin, RichText, Stroke, Ui};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering, compiler_fence};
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

#[derive(PartialEq, Clone, Copy)]
enum Page {
    Home,
    Dashboard,
    Shields,
    Vpn,
    Vault,
    Optimize,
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
    domain_count: usize,
    domain_stamp: Option<(u64, std::time::SystemTime)>,
    vpn: vpn::VpnView,
    vault_exists: bool,
    rules: bool,
    rules_modified: Option<std::time::SystemTime>,
    clam: bool,
    items: Vec<quarantine::Item>,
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
    StatusSnapshot {
        generation: 0,
        protected: guard::is_running(),
        service_installed: service::is_installed(),
        service_running: service::running(),
        amsi_installed: amsi::is_installed(),
        amsi_status: amsi::status(),
        driver_installed: driver::is_driver_installed(),
        driver_status: driver::status(),
        web_enabled: web::is_enabled(),
        domain_count,
        domain_stamp: stamp,
        vpn: vpn::view(),
        vault_exists: vault::exists(),
        rules: rules_meta.is_some(),
        rules_modified: rules_meta.and_then(|m| m.modified().ok()),
        clam: clam::is_installed(),
        items: quarantine::list(),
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
    /// Result of the last action: (is an error, text).
    message: Mutex<Option<(bool, String)>>,
    /// Latest periodic status snapshot computed off the UI thread.
    status: Mutex<Option<StatusSnapshot>>,
    /// Generation counter incremented on refresh start and status invalidation.
    status_generation: AtomicU64,
    /// Prevents overlapping background status refreshes when disk or SCM queries are slow.
    refresh_in_flight: AtomicBool,
    /// Signals that state changed and a fresh background refresh should start as soon as possible.
    refresh_dirty: AtomicBool,
    /// Cached live Web Shield health status (probed off the UI thread).
    web_status: Mutex<Option<(bool, String)>>,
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
}

struct App {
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
    events: Vec<store::Event>,
    startup: Option<Result<StartupSnapshot, String>>,
    confirm_delete: Option<String>,
}

impl Drop for App {
    fn drop(&mut self) {
        wipe_str(&mut self.vault_pass);
        wipe_str(&mut self.vault_confirm);
        wipe_str(&mut self.new_pass);
        wipe_str(&mut self.new_notes);
        wipe_str(&mut self.generated);
    }
}

pub fn run() -> Result<(), String> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([960.0, 700.0]).with_min_inner_size([640.0, 480.0]),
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
            Ok("quarantine") => Page::Quarantine,
            Ok("activity") => Page::Activity,
            _ => Page::Home,
        };
        Ok(Box::new(App::new(page)))
    }))
    .map_err(|e| e.to_string())
}

impl App {
    fn new(page: Page) -> Self {
        Self {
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

fn pill(ui: &mut Ui, label: &str, on: Option<bool>) {
    let (color, border, state) = match on {
        Some(true) => (SAFE, SAFE, "On"),
        Some(false) => (SOFT, LINE, "Off"),
        None => (SOFT, LINE, "Checking..."),
    };
    let text = format!("{label}: {state}");
    egui::Frame::new()
        .fill(PAPER)
        .stroke(Stroke::new(1.0, border))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).small().color(color).strong());
        });
}

impl App {
    fn busy(&self) -> bool {
        self.shared.task.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    fn start(&mut self, label: &str, work: impl FnOnce(&Shared) -> Result<String, String> + Send + 'static) {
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
                Ok(s) => (false, s),
                Err(e) => (true, e),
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
        self.domain_count = snap.domain_count;
        self.domain_stamp = snap.domain_stamp;
        self.vpn = snap.vpn;
        self.vault_exists = snap.vault_exists;
        self.rules = snap.rules;
        self.rules_modified = snap.rules_modified;
        self.clam = snap.clam;
        self.items = snap.items;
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
            (true, _, _) => (INK, "Windows service is running", "The service uses its own detection rules and quarantine. This window shows your account’s rules and scans."),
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

    fn quarantine_tab_label(&self) -> String {
        if !self.status_loaded {
            "Quarantine (Checking...)".into()
        } else {
            format!("Quarantine ({})", self.items.len())
        }
    }

    fn quarantine_empty_message(&self) -> Option<&'static str> {
        if !self.status_loaded {
            Some("Checking...")
        } else if self.items.is_empty() {
            Some("Quarantine is empty. Threats Holdfast removes are kept here so you can undo a mistake.")
        } else {
            None
        }
    }

    fn shield_pills(&self, ui: &mut Ui) {
        ui.horizontal_wrapped(|ui| {
            pill(ui, "Service", self.status_loaded.then_some(self.service_running));
            pill(ui, "AMSI", self.status_loaded.then_some(self.amsi_installed));
            pill(ui, "Web Shield", self.status_loaded.then_some(self.web_enabled));
            pill(ui, "VPN", self.status_loaded.then_some(self.vpn.running));
            pill(ui, "Kernel Driver", self.status_loaded.then_some(self.driver_installed));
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
        if self.vpn.running {
            let detail = if self.vpn.summary.is_empty() { "Connected" } else { self.vpn.summary.as_str() };
            (SAFE, "VPN is connected", detail)
        } else if !self.vpn.client_installed {
            let detail = if self.vpn.summary.is_empty() {
                "WireGuard for Windows is not installed."
            } else {
                self.vpn.summary.as_str()
            };
            (WARN, "WireGuard not installed", detail)
        } else if !self.vpn.imported {
            let detail = if self.vpn.summary.is_empty() {
                "No WireGuard configuration imported."
            } else {
                self.vpn.summary.as_str()
            };
            (SOFT, "VPN not configured", detail)
        } else {
            let detail = if self.vpn.summary.is_empty() {
                "Disconnected"
            } else {
                self.vpn.summary.as_str()
            };
            (SOFT, "VPN is disconnected", detail)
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

    fn shields_page(&mut self, ui: &mut Ui) {
        let busy = self.busy();

        card(ui, |ui| {
            ui.label(RichText::new("Tamper-Resistant Windows Service").size(18.0).strong());
            let (status_text, color) = match (self.service_installed, self.service_running) {
                (true, true) => ("Running as SYSTEM. Non-admin malware cannot stop it.", SAFE),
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
                        if ui.button("Remove service").clicked() {
                            self.start("Removing Holdfast service", |_| service::command("uninstall-service", &[]));
                        }
                    }
                });
            });
        });

        card(ui, |ui| {
            ui.label(RichText::new("AMSI In-Memory Script Shield").size(18.0).strong());
            let amsi_text = if self.amsi_status.is_empty() { "Checking AMSI shield status..." } else { self.amsi_status.as_str() };
            ui.label(RichText::new(amsi_text).color(if self.amsi_installed { SAFE } else { SOFT }));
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
            let probed = self.shared.web_status.lock().unwrap_or_else(|e| e.into_inner()).clone();
            let (desc, color) = match probed {
                Some((active, ref text)) => (text.clone(), if active { SAFE } else if self.web_enabled { WARN } else { SOFT }),
                None => (
                    format!(
                        "{} ({} domains loaded; press Check health to probe 127.0.0.53)",
                        if self.web_enabled { "Configured on" } else { "Off (command-line URL warnings only)" },
                        self.domain_count
                    ),
                    if self.web_enabled { WARN } else { SOFT },
                ),
            };
            ui.label(RichText::new(desc).color(color));
            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if self.web_enabled {
                        if ui.button("Disable Web Shield").clicked() {
                            let shared = self.shared.clone();
                            self.start("Disabling Web Shield", move |_| {
                                let msg = web::disable()?;
                                *shared.web_status.lock().unwrap_or_else(|e| e.into_inner()) = Some((false, web::status()));
                                Ok(msg)
                            });
                        }
                    } else if ui.add(primary("Enable Web Shield (Admin)", SAFE)).clicked() {
                        let shared = self.shared.clone();
                        self.start("Enabling Web Shield", move |_| {
                            let msg = web::enable()?;
                            let ok = web::is_listening();
                            *shared.web_status.lock().unwrap_or_else(|e| e.into_inner()) = Some((ok, msg.clone()));
                            Ok(msg)
                        });
                    }
                    if ui.button("Check health").clicked() {
                        let shared = self.shared.clone();
                        self.start("Checking Web Shield listener", move |_| {
                            let ok = web::is_listening();
                            let msg = web::status();
                            *shared.web_status.lock().unwrap_or_else(|e| e.into_inner()) = Some((ok, msg.clone()));
                            Ok(msg)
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
            ui.label(RichText::new(driver_text).color(if self.driver_installed { SAFE } else { SOFT }));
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
                        Err(e) => *self.shared.message.lock().unwrap_or_else(|e| e.into_inner()) = Some((true, e)),
                    }
                }
                if !self.generated.is_empty() {
                    if ui.button("Copy").clicked() {
                        ui.ctx().copy_text(self.generated.clone());
                        *self.shared.message.lock().unwrap_or_else(|e| e.into_inner()) = Some((false, "Generated password copied to clipboard".into()));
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
                                *self.shared.message.lock().unwrap_or_else(|e| e.into_inner()) = Some((true, "The two passphrases differ.".into()));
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
                        *self.shared.message.lock().unwrap_or_else(|e| e.into_inner()) = Some((false, "Vault locked.".into()));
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
                        *self.shared.message.lock().unwrap_or_else(|e| e.into_inner()) = Some((true, "Title and password are required.".into()));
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
                            ui.ctx().copy_text(pw.clone());
                            wipe_str(&mut pw);
                            *self.shared.message.lock().unwrap_or_else(|e| e.into_inner()) = Some((false, format!("Copied password for {title}.")));
                        }
                    }
                    if !username.is_empty() && ui.button("Copy username").clicked() {
                        ui.ctx().copy_text(username.clone());
                        *self.shared.message.lock().unwrap_or_else(|e| e.into_inner()) = Some((false, format!("Copied username for {title}.")));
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

    fn scan_status(&mut self, ui: &mut Ui, scan: &Scan) {
        let p = &scan.progress;
        let result = scan.result.get();
        let done = result.is_some();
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
        if done && !threats.is_empty() && ui.add(primary("Quarantine all threats", ALERT)).clicked() {
            self.isolate(scan, &threats);
        }
        for f in &findings {
            ui.separator();
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if done && ui.button("Quarantine").clicked() {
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

    fn isolate(&mut self, scan: &Scan, chosen: &[Finding]) {
        let mut failed = Vec::new();
        for f in chosen {
            match quarantine::add(f) {
                Ok(()) => {
                    store::log_event("blocked", format!("Quarantined {} ({})", f.path.display(), f.threat));
                    scan.progress.findings.lock().unwrap().retain(|x| x.path != f.path);
                }
                Err(e) => failed.push(format!("{}: {e}", f.path.display())),
            }
        }
        *self.shared.message.lock().unwrap() = Some(if failed.is_empty() {
            (false, format!("{} moved to quarantine", chosen.len()))
        } else {
            (true, failed.join("\n"))
        });
        self.invalidate_status();
    }

    fn quarantine_page(&mut self, ui: &mut Ui) {
        if self.service_running {
            card(ui, |ui| {
                ui.label(RichText::new("The Windows service keeps its own SYSTEM quarantine vault separately for security. This list shows threats quarantined by your user account.").small().color(SOFT));
            });
        }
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
                            Ok(s) => (false, s.into()),
                            Err(e) => (true, e.to_string()),
                        });
                        self.invalidate_status();
                    }
                });
            });
        }
    }

    fn activity(&mut self, ui: &mut Ui) {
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
        ui.ctx().request_repaint_after(Duration::from_millis(if self.busy() { 150 } else { 1000 }));
        egui::CentralPanel::default().frame(egui::Frame::new().fill(PAPER).inner_margin(Margin::same(24))).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Holdfast").size(20.0).strong());
                ui.add_space(16.0);
                let kept = self.quarantine_tab_label();
                for (page, name) in [
                    (Page::Home, "Home"),
                    (Page::Dashboard, "Dashboard"),
                    (Page::Shields, "Shields"),
                    (Page::Vpn, "VPN"),
                    (Page::Vault, "Vault"),
                    (Page::Optimize, "Optimize"),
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
            if let Some((bad, text)) = self.shared.message.lock().unwrap().as_ref().filter(|m| !m.1.is_empty()) {
                ui.label(RichText::new(text).color(if *bad { ALERT } else { SAFE }));
            }
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| match self.page {
                Page::Home => self.home(ui),
                Page::Dashboard => self.dashboard_page(ui),
                Page::Shields => self.shields_page(ui),
                Page::Vpn => self.vpn_page(ui),
                Page::Vault => self.vault_page(ui),
                Page::Optimize => self.optimize_page(ui),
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
                vpn: vpn::VpnView { client_installed: true, imported: true, running: true, summary: "Connected".into() },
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
                vpn: vpn::VpnView { client_installed: true, imported: true, running: true, summary: "Connected".into() },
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
        assert_eq!(loaded.vpn_title, "VPN is connected");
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
        assert_eq!(after_stale.vpn_title, "VPN is connected");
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
}
