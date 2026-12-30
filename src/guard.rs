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
use windows_sys::Win32::UI::Shell::FOLDERID_UserProfiles;

// Declared here because the guard was their only user.
#[path = "ransom.rs"]
pub mod ransom;
#[path = "script.rs"]
mod script;

const SHARING_VIOLATION: i32 = 32;
/// Ransomware usually starts encrypting soon after launch.
const RECENT_START: Duration = Duration::from_secs(600);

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

fn defer_to_service(service: bool, running: impl FnOnce() -> bool) -> bool {
    // The user guard stands by while SYSTEM owns file and process responses.
    !service && running()
}

fn refresh(roots: &[(PathBuf, bool)], planted: &mut Vec<PathBuf>) {
    let folders: HashSet<_> = roots.iter().flat_map(|(root, profiles)| ransom::folders(root, *profiles)).collect();
    planted.retain(|p| p.parent().is_some_and(|dir| folders.contains(dir)));
    for path in folders.iter().flat_map(|dir| ransom::plant(dir)) {
        // A changed decoy must stay armed until the queued tamper check sees it.
        if !planted.contains(&path) {
            planted.push(path);
        }
    }
}

pub fn run() -> Result<(), String> {
    run_as(false)
}

pub fn run_as(service: bool) -> Result<(), String> {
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
    let mut watched = Vec::new();
    let profiles = win::known_folder(&FOLDERID_UserProfiles).ok();
    for root in watch_roots() {
        match watcher.watch(&root, RecursiveMode::Recursive) {
            Ok(()) => {
                watched.push((root.clone(), profiles.as_ref() == Some(&root)));
            }
            Err(e) => store::log_event("warning", format!("Cannot watch {}: {e}", root.display())),
        }
    }
    if watched.is_empty() {
        return Err("no folder could be watched".into());
    }
    if current(&engine).rules_loaded {
        store::log_event("info", "Protection is on");
    } else {
        store::log_event("warning", "Guard started without usable malware rules. Trying to download them.");
    }

    let shared = engine.clone();
    std::thread::spawn(move || watch_processes(&shared, service));
    let shared = engine.clone();
    std::thread::spawn(move || keep_updated(&shared));
    let dns_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let dns_flag = dns_stop.clone();
    let shared = engine.clone();
    std::thread::spawn(move || {
        crate::web::run_dns_loop(
            crate::web::LISTEN_ADDR,
            &dns_flag,
            || crate::web::is_enabled() && !defer_to_service(service, crate::service::running),
            || current(&shared),
            |qname, matched| {
                let text = format!("Web Shield blocked {qname} (matched {matched})");
                store::log_event("blocked", &text);
                notify_user("Malicious site blocked", &format!("Blocked {qname}"));
            },
        );
    });
    watch_files(&engine, &rx, &watched, service);
    dns_stop.store(true, std::sync::atomic::Ordering::Relaxed);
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
        if Instant::now() >= next_update && (!current(engine).rules_loaded || update::is_due()) {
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
    let running = process.is_some_and(|p| p.path().as_ref() == Some(&f.path));
    if let Some(p) = process
        && !p.kill()
    {
        store::log_event("warning", format!("Could not stop {path}"));
    }
    let request_block = running || f.path.extension().is_some_and(|e| ["exe", "com", "scr"].iter().any(|s| e.eq_ignore_ascii_case(s)));
    let result = quarantine::add_with_firewall(&f, request_block);
    if running || (result.is_ok() && request_block) {
        crate::firewall::block(&f.path);
    }
    match result {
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

fn watch_files(engine: &Shared, rx: &mpsc::Receiver<notify::Result<notify::Event>>, roots: &[(PathBuf, bool)], service: bool) {
    const SETTLE: Duration = Duration::from_millis(300);
    let pool = rayon::ThreadPoolBuilder::new().num_threads(8).build().expect("guard threads");
    let own = store::data_dir();
    let canaries = Arc::new(Mutex::new(Vec::new()));
    let mut next_refresh = Instant::now();
    let mut pending: HashMap<PathBuf, Pending> = HashMap::new();
    let (retry_tx, retry_rx) = mpsc::channel();
    while !stop_path().exists() {
        if defer_to_service(service, crate::service::running) {
            pending.clear();
            for _ in rx.try_iter().take(4096) {}
            for _ in retry_rx.try_iter() {}
            next_refresh = Instant::now();
            std::thread::sleep(Duration::from_millis(250));
            continue;
        }
        if Instant::now() >= next_refresh {
            refresh(roots, &mut canaries.lock().unwrap());
            next_refresh = Instant::now() + Duration::from_secs(300);
        }
        let first = rx.recv_timeout(Duration::from_millis(100)).ok();
        for event in first.into_iter().chain(rx.try_iter()).take(4096) {
            match event {
                Ok(e) => {
                    if e.need_rescan() {
                        // Windows dropped events under heavy load, so look at the usual landing spots again.
                        store::log_event("warning", "Too many file changes at once, checking key folders again");
                        let landing = scan::quick_targets().into_iter().filter(|p| {
                            may_stop(p) && roots.iter().any(|(root, _)| win::starts_with_ignore_case(p, root))
                        });
                        for f in landing.flat_map(|t| {
                            // A huge Temp must not delay rechecking the next profile's Startup.
                            let limit = if t.file_name().is_some_and(|n| n.eq_ignore_ascii_case("Temp")) { 4096 } else { usize::MAX };
                            walkdir::WalkDir::new(t).max_depth(scan::QUICK_DEPTH).into_iter()
                                .take(limit).flatten().filter(|e| e.file_type().is_file())
                        }) {
                            pending.entry(f.into_path()).or_insert(Pending { due: Instant::now(), tries: 0 });
                        }
                        // Mass encryption causes this overload. A missing decoy may just have been deleted by the user.
                        for f in canaries.lock().unwrap().iter().filter(|c| c.exists()) {
                            pending.entry(f.clone()).or_insert(Pending { due: Instant::now(), tries: 0 });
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
        }
        for (path, p) in retry_rx.try_iter() {
            pending.entry(path).or_insert(p);
        }
        let now = Instant::now();
        let due: Vec<_> = pending.extract_if(|_, p| p.due <= now).collect();
        // Each file is its own job, so one slow document cannot hold up the next threat.
        for (path, p) in due {
            let (engine, retry, canaries) = (current(engine), retry_tx.clone(), canaries.clone());
            pool.spawn(move || {
                let busy = check_canary(&canaries, &path).or_else(|| check_file(&engine, &mut engine.scanner(), &path));
                let Some(busy) = busy else { return };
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

/// Raises the alarm when a decoy was changed. Returns the error when it is locked, so it can be tried again.
fn check_canary(canaries: &Mutex<Vec<PathBuf>>, path: &Path) -> Option<std::io::Error> {
    // The name check keeps ordinary files from waiting on the lock.
    if !ransom::is_canary(path) {
        return None;
    }
    // Held during the response, so decoys changed together lead to one response.
    let mut canaries = canaries.lock().unwrap();
    if !canaries.iter().any(|c| c == path) {
        return None;
    }
    match ransom::is_tampered(path) {
        Ok(false) => return None,
        Ok(true) => stop_ransomware(path),
        Err(e) => return (e.raw_os_error() == Some(SHARING_VIOLATION)).then_some(e),
    }
    // Every decoy changed so far belongs to this alarm. The untouched ones stay armed.
    canaries.retain(|c| !ransom::is_tampered(c).unwrap_or(false));
    None
}

/// Windows does not tell who wrote a file without a driver, so the culprit is a guess. It is stopped only
/// when a single program fits, because stopping the wrong one could lose the user's work.
fn stop_ransomware(canary: &Path) {
    let changed = format!("Possible ransomware: decoy file {} was changed", canary.display());
    let suspects = recent_unknown_programs();
    let Some(path) = only_program(suspects.iter().map(|(_, path)| path.as_path())) else {
        let mut names: Vec<_> = suspects.iter().map(|(_, path)| path.display().to_string()).collect();
        names.sort();
        names.dedup();
        let names = if names.is_empty() { "none".into() } else { names.join(", ") };
        store::log_event("warning", format!("{changed}. Nothing was stopped: no single program fits (candidates: {names})"));
        notify_user("Possible ransomware", "A decoy file was changed. Holdfast could not tell which program did it. Disconnect from the network and check your files.");
        return;
    };
    let guess = format!("{} (best guess: the only unsigned program started in the last 10 minutes)", path.display());
    // Every copy is tried, even after one fails.
    let failed = suspects.iter().filter(|(process, _)| !process.kill()).count();
    crate::firewall::block(path);
    if failed == 0 {
        store::log_event("blocked", format!("{changed}. Stopped {guess}"));
        notify_user("Possible ransomware stopped", &format!("A decoy file was changed. Holdfast stopped {}. Check your files.", path.display()));
    } else {
        store::log_event("warning", format!("{changed}. Could not stop {guess}"));
        notify_user("Possible ransomware still running", &format!("A decoy file was changed. Holdfast could not stop {}.", path.display()));
    }
}

/// `is_risky` accepts every .exe, so signed programs, Windows and Holdfast itself are ruled out as well.
fn recent_unknown_programs() -> Vec<(win::Process, PathBuf)> {
    let (own, windows) = (store::data_dir(), win::windows_dir());
    let me = std::env::current_exe().and_then(fs::read).ok();
    let fits = |process: &win::Process, path: &Path| {
        process.age().is_some_and(|age| age < RECENT_START)
            && may_stop(path)
            && engine::is_risky(path, &[])
            && ![&own, &windows].iter().any(|dir| win::starts_with_ignore_case(path, dir))
            && !win::is_signed(path)
            // The window may run from another copy than the guard.
            && fs::read(path).ok() != me
    };
    let ids = win::process_ids().into_iter().filter(|&p| p != std::process::id());
    let open = ids.filter_map(|pid| {
        let process = win::Process::open(pid)?;
        let path = process.path()?;
        Some((process, path))
    });
    open.filter(|(process, path)| fits(process, path)).collect()
}

/// The program all suspects are copies of, or nothing when there are none or several.
fn only_program<'a>(mut paths: impl Iterator<Item = &'a Path>) -> Option<&'a Path> {
    let first = paths.next()?;
    paths.all(|p| p == first).then_some(first)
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

#[derive(Default)]
struct Memory {
    /// Cache keys of programs and scripts that were clean.
    clean: Mutex<HashSet<u64>>,
    /// Command lines already reported, so a scheduled task does not raise the same alarm all day.
    reported: Mutex<HashSet<String>>,
}

fn watch_processes(engine: &Shared, service: bool) {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(4).build().expect("process threads");
    let mut seen: HashSet<u32> = HashSet::new();
    let memory: Arc<Memory> = Arc::default();
    loop {
        if defer_to_service(service, crate::service::running) {
            seen.clear();
            std::thread::sleep(Duration::from_millis(250));
            continue;
        }
        let ids: HashSet<u32> = win::process_ids().into_iter().collect();
        for &pid in ids.difference(&seen).filter(|&&p| p != std::process::id()) {
            // Opened right away, so the id still belongs to this program when the check ends.
            let Some(process) = win::Process::open(pid) else { continue };
            // Read now, because it is gone when the program ends.
            let command = process.command_line();
            let (engine, memory) = (current(engine), memory.clone());
            pool.spawn(move || {
                if let Some(command) = command {
                    check_script(&engine, &process, &command, &memory);
                }
                check_process(&engine, &process, &memory);
            });
        }
        seen = ids;
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn check_process(engine: &Engine, process: &win::Process, memory: &Memory) {
    let Some(path) = process.path().filter(|p| may_stop(p)) else { return };
    if let Some(verdict) = check_once(engine, &path, memory) {
        respond(&path, verdict, Some(process));
    }
}

/// Nothing when the file is clean, was clean before and has not changed, or cannot be looked at.
fn check_once(engine: &Engine, path: &Path, memory: &Memory) -> Option<Verdict> {
    let meta = path.metadata().ok()?;
    let key = scan::cache_key(path, &meta, engine.version);
    if memory.clean.lock().unwrap().contains(&key) {
        return None;
    }
    let verdict = engine.scan_file(&mut engine.scanner(), path);
    if matches!(verdict, Verdict::Clean) {
        memory.clean.lock().unwrap().insert(key);
        return None;
    }
    Some(verdict)
}

/// Looks at what a script host was told to run. The script has already started by now, so this limits the damage.
fn check_script(engine: &Engine, process: &win::Process, command: &str, memory: &Memory) {
    let Some(program) = process.path() else { return };
    if may_stop(&program)
        && let Some(why) = script::ransomware_command(&program, command)
    {
        let excerpt: String = script::redact(command).chars().take(300).collect();
        if process.kill() {
            let text = format!("Blocked ransomware rollback wipe: {why}. Command: {excerpt}");
            store::log_event("blocked", &text);
            notify_user("Ransomware wipe blocked", &format!("{why}. Holdfast stopped the process."));
        } else {
            let text = format!("Possible ransomware rollback wipe (could not stop): {why}. Command: {excerpt}");
            store::log_event("warning", &text);
            notify_user("Shadow copy wipe detected", &format!("{why}. Disconnect from the network and check your PC."));
        }
        return;
    }
    let host = script::host(&program);
    if may_stop(&program) {
        let decoded = match host {
            Some("powershell" | "pwsh") => script::decoded(command),
            _ => None,
        };
        if let Some(domain) = engine.domains.find(command).or_else(|| engine.domains.find(decoded.as_deref()?)) {
            let text = format!("{} started with a URL on the web blocklist ({domain}). Nothing was stopped.", program.display());
            store::log_event("warning", &text);
            notify_user("Suspicious URL", &text);
        }
    }
    let Some(host) = host else { return };
    let running = script::running(host, command);
    for path in script::named(host, command).into_iter().filter(|p| p.is_file() && may_stop(p)) {
        let Some(verdict) = check_once(engine, &path, memory) else { continue };
        if running.as_ref() == Some(&path) {
            respond(&path, verdict, Some(process));
            continue;
        }
        // The host may only be reading this file, or be a window the user works in, so it is left running.
        let malicious = matches!(&verdict, Verdict::Found(f) if f.level == Level::Malicious);
        if let Some(e) = respond(&path, verdict, None) {
            store::log_event("warning", format!("Threat NOT removed: {}: {e}", path.display()));
        }
        if malicious {
            let text = format!("{host} was started with {} and was not stopped. It may still be running it.", path.display());
            store::log_event("warning", text.as_str());
            notify_user("Check a running script", &text);
        }
    }
    if may_stop(&program) {
        report_fileless(host, command, memory);
    }
}

/// Only reports. Honest installers use the same tricks, and stopping one halfway could do harm.
fn report_fileless(host: &str, command: &str, memory: &Memory) {
    let why = script::suspicious(host, command);
    if why.is_empty() {
        return;
    }
    {
        let mut reported = memory.reported.lock().unwrap();
        // Each can be 32,000 characters long, so they are not kept forever.
        if reported.len() >= 1000 {
            reported.clear();
        }
        if !reported.insert(command.into()) {
            return;
        }
    }
    // Shortened last, so a cut cannot hide the word that marks a secret.
    let excerpt: String = script::redact(command).chars().take(300).collect();
    let text = format!("{host} was started in a way attacks often use: {}. Nothing was stopped", why.join(", "));
    let kind = if why == [script::ENCODED] { "info" } else { "warning" };
    store::log_event(kind, format!("{text}. Command: {excerpt}"));
    if kind == "warning" {
        notify_user("Suspicious script", &format!("{text}. If you did not start this, disconnect from the network and run a scan."));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn guard_regression_service_owns_protection_only_while_running() {
        assert!(defer_to_service(false, || true));
        assert!(!defer_to_service(true, || true));
        assert!(!defer_to_service(false, || false));
    }

    #[test]
    fn guard_regression_refresh_adds_profiles_without_disarming_changed_decoys() {
        let users = std::env::temp_dir().join(format!("hf-refresh-{}", std::process::id()));
        let roots = [(users.clone(), true)];
        let mut planted = Vec::new();
        fs::create_dir_all(users.join(r"ann\Documents")).unwrap();
        refresh(&roots, &mut planted);
        let changed = users.join(r"ann\Documents\passwords.txt");
        assert!(planted.contains(&changed));
        fs::write(&changed, "changed").unwrap();
        fs::create_dir_all(users.join(r"bob\Desktop")).unwrap();
        refresh(&roots, &mut planted);
        refresh(&roots, &mut planted);
        assert!(planted.contains(&changed));
        assert!(ransom::is_tampered(&changed).unwrap());
        assert!(planted.contains(&users.join(r"bob\Desktop\passwords.txt")));
        assert_eq!(planted.len(), 6);
        fs::remove_dir_all(users).unwrap();
    }

    #[test]
    fn nothing_is_stopped_unless_one_program_fits() {
        let (a, b) = (Path::new("a.exe"), Path::new("b.exe"));
        assert_eq!(only_program([a, a].into_iter()), Some(a));
        assert_eq!(only_program([a, b].into_iter()), None);
        assert_eq!(only_program([].into_iter()), None);
    }
}
