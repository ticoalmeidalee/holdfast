//! The app window. Slow work runs on threads and hands results back through `Shared`.
use crate::engine::{Engine, Finding, Level};
use crate::scan::Progress;
use crate::{clam, engine, guard, quarantine, scan, store, update, win};
use eframe::egui::{self, Align, Color32, CornerRadius, Layout, Margin, RichText, Stroke, Ui};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const PAPER: Color32 = Color32::from_rgb(244, 241, 234);
const CARD: Color32 = Color32::from_rgb(253, 252, 249);
const LINE: Color32 = Color32::from_rgb(217, 211, 199);
const INK: Color32 = Color32::from_rgb(33, 37, 41);
const SOFT: Color32 = Color32::from_rgb(92, 94, 92);
const SAFE: Color32 = Color32::from_rgb(28, 98, 84);
const ALERT: Color32 = Color32::from_rgb(168, 50, 38);
const WARN: Color32 = Color32::from_rgb(138, 86, 8);

#[derive(PartialEq, Clone, Copy)]
enum Page {
    Home,
    Quarantine,
    Activity,
}

struct Scan {
    title: &'static str,
    progress: Progress,
    done: AtomicBool,
}

#[derive(Default)]
struct Shared {
    /// What the background task is doing, if one is running.
    task: Mutex<Option<String>>,
    /// Result of the last action: (is an error, text).
    message: Mutex<Option<(bool, String)>>,
}

struct App {
    page: Page,
    shared: Arc<Shared>,
    scan: Option<Arc<Scan>>,
    checked: Option<Instant>,
    protected: bool,
    rules: bool,
    clam: bool,
    items: Vec<quarantine::Item>,
    events: Vec<store::Event>,
    confirm_delete: Option<String>,
}

pub fn run() -> Result<(), String> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([860.0, 640.0]).with_min_inner_size([560.0, 440.0]),
        #[cfg(feature = "screenshot")] // eframe can only save screenshots with this renderer.
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    eframe::run_native("Holdfast", options, Box::new(|cc| {
        style(&cc.egui_ctx);
        let page = match std::env::var("HOLDFAST_PAGE").as_deref() {
            Ok("quarantine") => Page::Quarantine,
            Ok("activity") => Page::Activity,
            _ => Page::Home,
        };
        Ok(Box::new(App {
            page, shared: Arc::default(), scan: None, checked: None, protected: false, rules: false, clam: false,
            items: vec![], events: vec![], confirm_delete: None,
        }))
    }))
    .map_err(|e| e.to_string())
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

impl App {
    fn busy(&self) -> bool {
        self.shared.task.lock().unwrap().is_some()
    }

    fn start(&mut self, label: &str, work: impl FnOnce(&Shared) -> Result<String, String> + Send + 'static) {
        *self.shared.task.lock().unwrap() = Some(label.into());
        *self.shared.message.lock().unwrap() = None;
        let shared = self.shared.clone();
        std::thread::spawn(move || {
            let result = work(&shared);
            *shared.message.lock().unwrap() = Some(match result {
                Ok(s) => (false, s),
                Err(e) => (true, e),
            });
            *shared.task.lock().unwrap() = None;
        });
        self.checked = None;
    }

    fn start_scan(&mut self, title: &'static str, targets: Vec<PathBuf>, quick: bool, use_cache: bool) {
        let scan = Arc::new(Scan { title, progress: Progress::default(), done: AtomicBool::new(false) });
        self.scan = Some(scan.clone());
        self.start("Loading detection engines", move |shared| {
            win::lower_priority();
            let clam = clam::start();
            let engine = Engine::load();
            *shared.task.lock().unwrap() = Some(title.into());
            scan::run(&engine, &targets, quick, use_cache, &scan.progress);
            scan.done.store(true, Relaxed);
            let found = scan.progress.findings.lock().unwrap().len();
            store::log_event("info", format!("{title} finished: {found} found"));
            clam.map(|_| String::new()).map_err(|e| format!("Scanned without ClamAV: {e}"))
        });
    }

    fn refresh(&mut self) {
        if self.checked.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
            return;
        }
        self.checked = Some(Instant::now());
        self.protected = guard::is_running();
        self.rules = engine::rules_path().exists();
        self.clam = clam::is_installed();
        self.items = quarantine::list();
        self.events = store::recent_events(200);
    }

    fn home(&mut self, ui: &mut Ui) {
        let busy = self.busy();
        card(ui, |ui| {
            let (color, title, text) = match (self.protected, self.rules) {
                (true, true) => (SAFE, "Protection is on", "New files and programs are checked as they appear."),
                (true, false) => (WARN, "Protection is on, rules are missing", "Download the detection rules to catch real malware."),
                _ => (ALERT, "Protection is off", "Holdfast only checks files when you run a scan."),
            };
            ui.horizontal_wrapped(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new(title).size(28.0).strong().color(color));
                    ui.label(RichText::new(text).color(SOFT));
                });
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
            });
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
                    let age = engine::rules_path().metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
                    ui.label(match age {
                        Some(a) => format!("Rules updated {}", ago(store::now() - a.as_secs())),
                        None => "Rules not downloaded yet".into(),
                    });
                    if ui.button("Update now").clicked() {
                        self.start("Updating detection rules", |_| update::run());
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

    fn scan_status(&mut self, ui: &mut Ui, scan: &Scan) {
        let p = &scan.progress;
        let done = scan.done.load(Relaxed);
        let checked = p.scanned.load(Relaxed) + p.cached.load(Relaxed);
        let findings = p.findings.lock().unwrap().clone();
        ui.separator();
        if done {
            let stopped = p.cancel.load(Relaxed);
            let (text, color) = match (findings.len(), stopped) {
                (0, false) => ("No threats found".to_string(), SAFE),
                (0, true) => ("Stopped early, nothing found so far".into(), WARN),
                (1, _) => ("1 item found".into(), ALERT),
                (n, _) => (format!("{n} items found"), ALERT),
            };
            ui.label(RichText::new(format!("{}: {text}", scan.title)).strong().color(color));
        } else {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(format!("{checked} files checked"));
                if ui.button("Stop").clicked() {
                    p.cancel.store(true, Relaxed);
                }
            });
            let current = p.current.lock().unwrap().display().to_string();
            ui.add(egui::Label::new(RichText::new(current).small().color(SOFT)).truncate());
        }
        if done {
            let mut line = format!("{checked} files checked");
            for (n, what) in [(p.incomplete.load(Relaxed), "could not be fully checked"), (p.cloud_only.load(Relaxed), "online-only files skipped")] {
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
        self.checked = None;
    }

    fn quarantine_page(&mut self, ui: &mut Ui) {
        if self.items.is_empty() {
            card(ui, |ui| ui.label("Quarantine is empty. Threats Holdfast removes are kept here so you can undo a mistake."));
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
                        self.checked = None;
                    }
                });
            });
        }
    }

    fn activity(&self, ui: &mut Ui) {
        card(ui, |ui| {
            if self.events.is_empty() {
                ui.label("Nothing has happened yet.");
            }
            for e in &self.events {
                let (word, color) = match e.kind.as_str() {
                    "blocked" => ("Blocked", ALERT),
                    "warning" => ("Warning", WARN),
                    _ => ("Info", SAFE),
                };
                ui.label(RichText::new(format!("{word}, {}", ago(e.time))).small().color(color));
                ui.add(egui::Label::new(&e.text).wrap());
                ui.add_space(6.0);
            }
        });
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        self.refresh();
        ui.ctx().request_repaint_after(Duration::from_millis(if self.busy() { 150 } else { 1000 }));
        egui::CentralPanel::default().frame(egui::Frame::new().fill(PAPER).inner_margin(Margin::same(24))).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Holdfast").size(20.0).strong());
                ui.add_space(16.0);
                let kept = format!("Quarantine ({})", self.items.len());
                for (page, name) in [(Page::Home, "Home"), (Page::Quarantine, kept.as_str()), (Page::Activity, "Activity")] {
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
                Page::Quarantine => self.quarantine_page(ui),
                Page::Activity => self.activity(ui),
            });
        });
    }
}
