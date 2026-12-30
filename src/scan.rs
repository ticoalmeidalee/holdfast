//! On-demand scans over many files in parallel.
use crate::engine::{Engine, Finding, TOO_BIG, TOO_COMPLEX, Verdict, is_cloud_only};
use crate::guard::ransom;
use crate::{store, win};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::Metadata;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use walkdir::WalkDir;
use windows_sys::Win32::UI::Shell::FOLDERID_UserProfiles;

#[derive(Default)]
pub struct Progress {
    pub scanned: AtomicU64,
    /// Unchanged since an earlier clean scan with the same definitions.
    pub cached: AtomicU64,
    pub incomplete: AtomicU64,
    pub cloud_only: AtomicU64,
    pub current: Mutex<PathBuf>,
    pub findings: Mutex<Vec<Finding>>,
    pub reasons: Mutex<Vec<(PathBuf, String)>>,
    pub cancel: AtomicBool,
}

/// Keep the original finding count even after the UI moves items to quarantine.
pub struct Summary {
    pub found: usize,
    pub gaps: Vec<&'static str>,
}

impl Summary {
    pub fn headline(&self) -> String {
        let found = match self.found {
            0 if self.gaps.is_empty() => return "No threats found".into(),
            0 => return "Scan incomplete".into(),
            1 => "1 item found".into(),
            n => format!("{n} items found"),
        };
        if self.gaps.is_empty() { found } else { format!("{found} (scan incomplete)") }
    }
}

impl Progress {
    pub fn summary(&self, engine: &Engine) -> Summary {
        let mut gaps = Vec::new();
        if self.cancel.load(Relaxed) {
            gaps.push("Stopped early.");
        }
        if !engine.rules_loaded {
            gaps.push("Malware rules missing or invalid. Run holdfast update and scan again.");
        }
        if !engine.use_clam && crate::clam::is_installed() {
            gaps.push("The installed ClamAV engine was unavailable.");
        }
        if self.incomplete.load(Relaxed) > 0 {
            gaps.push("Some items could not be fully checked.");
        }
        if self.cloud_only.load(Relaxed) > 0 {
            gaps.push("Online-only files were skipped. Download them to scan their contents.");
        }
        if self.scanned.load(Relaxed) == 0 && self.cached.load(Relaxed) == 0 && gaps.is_empty() {
            gaps.push("No files were checked.");
        }
        Summary { found: self.findings.lock().unwrap().len(), gaps }
    }
}

pub fn cache_key(path: &Path, meta: &Metadata, version: u64) -> u64 {
    let mut h = Sha256::new();
    h.update(path.as_os_str().as_encoded_bytes());
    for n in [meta.file_size(), meta.last_write_time(), meta.creation_time(), version] {
        h.update(n.to_le_bytes());
    }
    u64::from_le_bytes(h.finalize()[..8].try_into().unwrap())
}

/// The places malware usually lands or starts from, plus every program running now.
pub fn quick_targets() -> Vec<PathBuf> {
    let env = |v: &str| std::env::var_os(v).map(PathBuf::from).unwrap_or_default();
    let startup = r"Microsoft\Windows\Start Menu\Programs\Startup";
    let profiles = win::known_folder(&FOLDERID_UserProfiles).ok();
    let mut t = user_folders(&env("USERPROFILE"), profiles.as_deref());
    t.extend([env("TEMP"), env("APPDATA").join(startup), env("ProgramData").join(startup)]);
    let mut running: Vec<_> =
        win::process_ids().into_iter().filter_map(|p| win::Process::open(p)?.path()).collect();
    running.sort();
    running.dedup();
    t.extend(running);
    t.retain(|p| p.exists());
    t
}

/// The landing folders in `home`, or in every profile when `home` is `profiles`, as it is for the service.
fn user_folders(home: &Path, profiles: Option<&Path>) -> Vec<PathBuf> {
    let holds_profiles = profiles == Some(home);
    let mut found = ransom::folders(home, holds_profiles);
    if holds_profiles {
        for profile in ransom::homes(home, true) {
            for relative in [r"AppData\Local\Temp", r"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"] {
                // WalkDir follows root links, so check every component before handing it a service target.
                let mut dir = profile.clone();
                if Path::new(relative).iter().all(|part| {
                    dir.push(part);
                    dir.symlink_metadata().is_ok_and(|m| m.is_dir() && m.file_attributes() & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT == 0)
                }) && dir.read_dir().is_ok() {
                    found.push(dir);
                }
            }
        }
    } else {
        // `folders` leaves out links, but a user may have moved these to another drive that way.
        found.extend(["Downloads", "Desktop"].map(|f| home.join(f)).into_iter().filter(|p| p.is_symlink()));
    }
    found
}

/// Earlier results by cache key: empty for clean, otherwise why the file could not be fully checked.
type Cache = HashMap<u64, String>;

fn load_cache(version: u64) -> Cache {
    let saved = std::fs::read(store::data_dir().join("cache.json")).unwrap_or_default();
    match serde_json::from_slice::<(u64, Cache)>(&saved) {
        Ok((v, cache)) if v == version => cache,
        _ => Cache::new(),
    }
}

/// A quick scan stays near the top of each folder and looks at recent arrivals. The rest is left to a full scan.
pub const QUICK_DEPTH: usize = 3;
const QUICK_AGE: Duration = Duration::from_secs(30 * 24 * 3600);

/// Copying a file keeps its old modified date but sets a new created date, so either one counts.
fn is_recent(meta: &Metadata) -> bool {
    [meta.created(), meta.modified()].into_iter().flatten().any(|t| t.elapsed().map_or(true, |age| age < QUICK_AGE))
}

pub fn run(engine: &Engine, targets: &[PathBuf], quick: bool, use_cache: bool, p: &Progress) {
    let depth = if quick { QUICK_DEPTH } else { usize::MAX };
    let known = if engine.rules_loaded { load_cache(engine.version) } else { Cache::new() };
    let fresh = Mutex::new(Vec::new());
    let own = store::data_dir();
    let threads = (std::thread::available_parallelism().map_or(4, |n| n.get()) / 2).max(1);
    let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().expect("scan threads");
    let files = targets
        .iter()
        // Links are not followed, so loops and double scans cannot happen.
        .flat_map(|t| WalkDir::new(t).max_depth(depth).into_iter().filter_entry(|e| e.path() != own))
        .take_while(|_| !p.cancel.load(Relaxed));
    let give_up = |path: PathBuf, why: String| {
        p.incomplete.fetch_add(1, Relaxed);
        p.reasons.lock().unwrap().push((path, why));
    };
    pool.install(|| {
        files.par_bridge().for_each_init(
            || engine.scanner(),
            |scanner, entry| {
                let entry = match entry {
                    Ok(e) if e.file_type().is_file() => e,
                    Ok(_) => return,
                    Err(e) => return give_up(e.path().map(Path::to_owned).unwrap_or_default(), e.to_string()),
                };
                let path = entry.path();
                let meta = match entry.metadata() {
                    Ok(m) => m,
                    Err(e) => return give_up(path.into(), e.to_string()),
                };
                // Depth 0 is a file named directly, such as a running program.
                if quick && entry.depth() > 0 && !is_recent(&meta) {
                    return;
                }
                if is_cloud_only(&meta) {
                    p.cloud_only.fetch_add(1, Relaxed);
                    return;
                }
                let key = cache_key(path, &meta, engine.version);
                if use_cache && let Some(why) = known.get(&key) {
                    if !why.is_empty() {
                        return give_up(path.into(), why.clone());
                    }
                    p.cached.fetch_add(1, Relaxed);
                    return;
                }
                *p.current.lock().unwrap() = path.into();
                match engine.scan_file(scanner, path) {
                    Verdict::Clean => fresh.lock().unwrap().push((key, String::new())),
                    Verdict::Found(f) => p.findings.lock().unwrap().push(f),
                    Verdict::Incomplete(why) => {
                        if why == TOO_BIG || why == TOO_COMPLEX {
                            fresh.lock().unwrap().push((key, why.clone()));
                        }
                        return give_up(path.into(), why);
                    }
                }
                p.scanned.fetch_add(1, Relaxed);
            },
        )
    });
    // A fallback scan must never seed clean results for a later successful rules load.
    if !engine.rules_loaded {
        return;
    }
    let mut all = known;
    all.extend(fresh.into_inner().unwrap());
    if let Ok(json) = serde_json::to_vec(&(engine.version, all)) {
        let _ = store::write_atomic(&own.join("cache.json"), &json);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recent_means_created_or_changed_lately() {
        let path = std::env::temp_dir().join(format!("holdfast-age-{}", std::process::id()));
        let file = std::fs::File::create(&path).unwrap();
        let old = std::time::SystemTime::now() - QUICK_AGE * 2;
        let times = std::fs::FileTimes::new().set_modified(old);
        file.set_times(times).unwrap();
        assert!(is_recent(&file.metadata().unwrap()), "just copied here");
        use std::os::windows::fs::FileTimesExt;
        file.set_times(times.set_created(old)).unwrap();
        assert!(!is_recent(&file.metadata().unwrap()));
        drop(file);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn guard_regression_user_folders_are_found_for_the_service_and_for_one_user() {
        let users = std::env::temp_dir().join(format!("holdfast-landing-{}", std::process::id()));
        let wanted = [r"ann\Desktop", r"ann\Documents", r"ann\Downloads", r"bob\Documents"].map(|f| users.join(f));
        for dir in wanted.iter().cloned().chain([users.join("moved")]) {
            std::fs::create_dir_all(dir).unwrap();
        }
        let extra = [r"ann\AppData\Local\Temp", r"bob\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"].map(|f| users.join(f));
        for dir in &extra {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::create_dir_all(users.join(r"Default\AppData\Local\Temp")).unwrap();
        std::fs::create_dir_all(users.join(r"moved\Local\Temp")).unwrap();
        std::fs::create_dir_all(users.join("eve")).unwrap();
        assert!(win::hidden(win::system32("cmd.exe")).args(["/c", "mklink", "/J"])
            .arg(users.join(r"eve\AppData")).arg(users.join("moved")).output().unwrap().status.success());
        // Someone who moved Downloads to another drive and left a link behind.
        let link = users.join(r"bob\Downloads");
        let mut mklink = win::hidden(win::system32("cmd.exe"));
        mklink.args(["/c", "mklink", "/J"]).arg(&link).arg(users.join("moved"));
        assert!(mklink.output().unwrap().status.success());

        let found = |home: &Path| {
            let mut v = user_folders(home, Some(&users));
            v.sort();
            v
        };
        let (service, ann, bob) = (found(&users), found(&users.join("ann")), found(&users.join("bob")));
        std::fs::remove_dir_all(&users).unwrap();
        let mut expected = wanted.to_vec();
        expected.extend(extra);
        expected.sort();
        assert_eq!(service, expected, "the service must not follow a user's link");
        assert_eq!(ann, wanted[..3]);
        assert_eq!(bob, [wanted[3].clone(), link]);
    }
}
