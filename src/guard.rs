//! Background protection: checks new and changed files, and every program that starts.
use crate::engine::{self, Engine, Level, Verdict};
use crate::{clam, quarantine, scan, store, update, win};
use notify::{EventKind, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, TryLockError};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock, mpsc};
use std::time::{Duration, Instant};

const SHARING_VIOLATION: i32 = 32;

type Shared = Arc<RwLock<Arc<Engine>>>;

fn lock_path() -> PathBuf {
    store::data_dir().join("guard.lock")
}
fn stop_path() -> PathBuf {
    store::data_dir().join("guard.stop")
}

pub fn is_running() -> bool {
    File::open(lock_path()).is_ok_and(|f| matches!(f.try_lock_shared(), Err(TryLockError::WouldBlock)))
}

const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";

/// Installs this .exe for the current user, starts protection now and at every sign-in.
pub fn turn_on() -> Result<(), String> {
    let err = |e: std::io::Error| e.to_string();
    let installed = store::data_dir().join("Holdfast.exe");
    let me = std::env::current_exe().map_err(err)?;
    if me != installed {
        stop()?;
        store::write_atomic(&installed, &fs::read(me).map_err(err)?).map_err(err)?;
    }
    let ok = win::hidden(win::system32("reg.exe"))
        .args(["add", RUN_KEY, "/v", "Holdfast", "/t", "REG_SZ", "/f", "/d"])
        .arg(format!("\"{}\" guard", installed.display()))
        .status()
        .map_err(err)?;
    if !ok.success() {
        return Err("could not add Holdfast to the sign-in programs".into());
    }
    win::hidden(&installed).arg("guard").spawn().map_err(err)?;
    wait_until(true).then_some(()).ok_or("protection did not start".into())
}

pub fn turn_off() -> Result<(), String> {
    // Fails when the entry is already gone, which is the goal anyway.
    let _ = win::hidden(win::system32("reg.exe")).args(["delete", RUN_KEY, "/v", "Holdfast", "/f"]).output();
    stop()
}

fn stop() -> Result<(), String> {
    if is_running() {
        fs::write(stop_path(), "").map_err(|e| e.to_string())?;
    }
    wait_until(false).then_some(()).ok_or("protection did not stop".into())
}

fn wait_until(running: bool) -> bool {
    (0..150).any(|_| {
        let done = is_running() == running;
        if !done {
            std::thread::sleep(Duration::from_millis(100));
        }
        done
    })
}

/// Everywhere a normal program can write. Programs started from anywhere else are checked at launch.
fn watch_roots() -> Vec<PathBuf> {
    #[cfg(debug_assertions)] // Tests must never touch real files or processes.
    if let Some(p) = std::env::var_os("HOLDFAST_WATCH") {
        return vec![p.into()];
    }
    ["USERPROFILE", "ProgramData", "PUBLIC"].iter().filter_map(|v| std::env::var_os(v).map(PathBuf::from)).collect()
}

fn may_stop(path: &Path) -> bool {
    #[cfg(debug_assertions)]
    if let Some(p) = std::env::var_os("HOLDFAST_WATCH") {
        return win::starts_with_ignore_case(path, Path::new(&p));
    }
    let _ = path;
    true
}

pub fn run() -> Result<(), String> {
    let lock = File::create(lock_path()).map_err(|e| e.to_string())?;
    if lock.try_lock().is_err() {
        return Ok(()); // already running
    }
    let _ = fs::remove_file(stop_path());
    win::lower_priority();
    let engine: Shared = Arc::new(RwLock::new(Arc::new(Engine::load())));

    // Watch before anything slow, so files that arrive during startup are not missed.
    let (tx, rx) = mpsc::channel();
    let mut watcher = notify::recommended_watcher(tx).map_err(|e| e.to_string())?;
    let mut watched = 0;
    for root in watch_roots() {
        match watcher.watch(&root, RecursiveMode::Recursive) {
            Ok(()) => watched += 1,
            Err(e) => store::log_event("warning", format!("Cannot watch {}: {e}", root.display())),
        }
    }
    if watched == 0 {
        return Err("no folder could be watched".into());
    }
    store::log_event("info", "Protection is on");

    let shared = engine.clone();
    std::thread::spawn(move || watch_processes(&shared));
    let shared = engine.clone();
    std::thread::spawn(move || keep_updated(&shared));
    watch_files(&engine, &rx);
    clam::stop();
    store::log_event("info", "Protection is off");
    Ok(())
}

fn current(engine: &Shared) -> Arc<Engine> {
    engine.read().unwrap().clone()
}

/// Starts ClamAV, refreshes definitions daily and swaps in a new engine whenever detection data changes.
fn keep_updated(engine: &Shared) {
    let mut next_update = Instant::now();
    let mut next_clam = Instant::now();
    let mut clam_error = String::new();
    let mut use_clam = false;
    loop {
        if Instant::now() >= next_clam {
            if let Err(e) = clam::start()
                && e != clam_error
            {
                store::log_event("warning", format!("ClamAV is off: {e}"));
                clam_error = e;
            }
            use_clam = clam::is_ready();
            next_clam = Instant::now() + Duration::from_secs(30);
        }
        if update::is_due() && Instant::now() >= next_update {
            next_update = Instant::now() + Duration::from_secs(3600);
            match update::run() {
                Ok(s) => store::log_event("info", s),
                Err(e) => store::log_event("warning", format!("Update failed, will retry in an hour: {e}")),
            }
        }
        if current(engine).version != engine::definitions_version() ^ use_clam as u64 {
            let new = Arc::new(Engine::load());
            *engine.write().unwrap() = new;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn respond(file: &Path, verdict: Verdict, process: Option<&win::Process>) -> Option<std::io::Error> {
    let f = match verdict {
        Verdict::Clean => return None,
        Verdict::Incomplete(why) => {
            if file.exists() {
                store::log_event("info", format!("Not fully checked: {} ({why})", file.display()));
            }
            return None;
        }
        Verdict::Found(f) => f,
    };
    // Read fresh from disk: the user may have restored this file a moment ago.
    if store::load_hashes("allowed.txt").contains(&f.sha256) {
        return None;
    }
    let path = f.path.display();
    if f.level == Level::Suspicious {
        store::log_event("warning", format!("Suspicious, left in place: {path} ({})", f.threat));
        return None;
    }
    if let Some(p) = process
        && !p.kill()
    {
        store::log_event("warning", format!("Could not stop {path}"));
    }
    match quarantine::add(&f) {
        Ok(()) => {
            store::log_event("blocked", format!("Quarantined {path} ({})", f.threat));
            notify_user("Threat blocked", &format!("{} was moved to quarantine.", f.path.display()));
        }
        // Still being written: the caller tries again.
        Err(e) if process.is_none() && e.raw_os_error() == Some(SHARING_VIOLATION) => return Some(e),
        Err(e) => {
            store::log_event("warning", format!("Threat NOT removed: {path} ({}): {e}", f.threat));
            notify_user("Threat found but not removed", &format!("{path}: {e}"));
        }
    }
    None
}

fn notify_user(title: &str, text: &str) {
    use tauri_winrt_notification::Toast;
    let _ = Toast::new(Toast::POWERSHELL_APP_ID).title(&format!("Holdfast: {title}")).text1(text).show();
}

struct Pending {
    due: Instant,
    tries: u32,
}

fn watch_files(engine: &Shared, rx: &mpsc::Receiver<notify::Result<notify::Event>>) {
    const SETTLE: Duration = Duration::from_millis(300);
    let pool = rayon::ThreadPoolBuilder::new().num_threads(8).build().expect("guard threads");
    let own = store::data_dir();
    let mut pending: HashMap<PathBuf, Pending> = HashMap::new();
    let (retry_tx, retry_rx) = mpsc::channel();
    while !stop_path().exists() {
        let mut next = rx.recv_timeout(Duration::from_millis(100)).ok();
        while let Some(event) = next {
            match event {
                Ok(e) => {
                    if e.need_rescan() {
                        // Windows dropped events under heavy load, so look at the usual landing spots again.
                        store::log_event("warning", "Too many file changes at once, checking key folders again");
                        let landing = scan::quick_targets().into_iter().filter(|p| may_stop(p));
                        for f in landing.flat_map(|t| walkdir::WalkDir::new(t).max_depth(scan::QUICK_DEPTH).into_iter().flatten()) {
                            pending.entry(f.into_path()).or_insert(Pending { due: Instant::now(), tries: 0 });
                        }
                    }
                    if matches!(e.kind, EventKind::Create(_) | EventKind::Modify(_) | EventKind::Any) {
                        for path in e.paths.into_iter().filter(|p| !p.starts_with(&own)) {
                            // Each write restarts the wait, so a download is checked once, when it is complete.
                            pending.insert(path, Pending { due: Instant::now() + SETTLE, tries: 0 });
                        }
                    }
                }
                Err(e) => store::log_event("warning", format!("File watching problem: {e}")),
            }
            next = rx.try_recv().ok();
        }
        for (path, p) in retry_rx.try_iter() {
            pending.entry(path).or_insert(p);
        }
        let now = Instant::now();
        let due: Vec<_> = pending.extract_if(|_, p| p.due <= now).collect();
        // Each file is its own job, so one slow document cannot hold up the next threat.
        for (path, p) in due {
            let (engine, retry) = (current(engine), retry_tx.clone());
            pool.spawn(move || {
                let Some(busy) = check_file(&engine, &mut engine.scanner(), &path) else { return };
                if p.tries >= 20 {
                    store::log_event("warning", format!("Could not check {}: {busy}", path.display()));
                    return;
                }
                let due = Instant::now() + Duration::from_millis(250 * (p.tries as u64 + 1));
                let _ = retry.send((path, Pending { due, tries: p.tries + 1 }));
            });
        }
    }
}

/// Returns the error when another program has the file locked, so it can be tried again.
fn check_file(engine: &Engine, scanner: &mut yara_x::Scanner, path: &Path) -> Option<std::io::Error> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || engine::is_cloud_only(&meta) {
        return None;
    }
    let mut head = [0; 16];
    let read = File::open(path).and_then(|mut f| f.read(&mut head));
    let len = match read {
        Ok(n) => n,
        // Only a locked program or script is worth waiting for. Browsers keep data files locked all day.
        Err(e) => return (e.raw_os_error() == Some(SHARING_VIOLATION) && engine::is_risky(path, &[])).then_some(e),
    };
    if engine::is_risky(path, &head[..len]) {
        return respond(path, engine.scan_file(scanner, path), None);
    }
    None
}

fn watch_processes(engine: &Shared) {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(4).build().expect("process threads");
    let mut seen: HashSet<u32> = HashSet::new();
    let clean: Arc<Mutex<HashSet<u64>>> = Arc::default();
    loop {
        let ids: HashSet<u32> = win::process_ids().into_iter().collect();
        for &pid in ids.difference(&seen).filter(|&&p| p != std::process::id()) {
            // Opened right away, so the id still belongs to this program when the check ends.
            let Some(process) = win::Process::open(pid) else { continue };
            let (engine, clean) = (current(engine), clean.clone());
            pool.spawn(move || check_process(&engine, &process, &clean));
        }
        seen = ids;
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn check_process(engine: &Engine, process: &win::Process, clean: &Mutex<HashSet<u64>>) {
    let Some(path) = process.path().filter(|p| may_stop(p)) else { return };
    let Ok(meta) = path.metadata() else { return };
    let key = scan::cache_key(&path, &meta, engine.version);
    if clean.lock().unwrap().contains(&key) {
        return;
    }
    match engine.scan_file(&mut engine.scanner(), &path) {
        Verdict::Clean => {
            clean.lock().unwrap().insert(key);
        }
        verdict => {
            respond(&path, verdict, Some(process));
        }
    }
}
