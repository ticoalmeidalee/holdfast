//! On-demand scans over many files in parallel.
use crate::engine::{Engine, Finding, LIST_UNREADABLE, TOO_BIG, TOO_COMPLEX, Verdict, is_cloud_only};
use crate::guard::ransom;
use crate::{store, win};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{File, Metadata};
use std::io::{self, Read, Seek, SeekFrom};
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
        // Needed besides the verdicts, because files that were clean before are not scanned again.
        if !engine.lists_loaded {
            gaps.push("A hash list could not be read. The Activity page shows which one.");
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

fn cache_key(path: &Path, meta: &Metadata, version: u64) -> u64 {
    let mut h = Sha256::new();
    h.update(path.as_os_str().as_encoded_bytes());
    for n in [meta.file_size(), meta.last_write_time(), meta.creation_time(), version] {
        h.update(n.to_le_bytes());
    }
    u64::from_le_bytes(h.finalize()[..8].try_into().unwrap())
}

/// How much of each end of a file goes into `content_key`.
const FINGERPRINT: u64 = 4 << 10;

/// `cache_key` plus the NTFS change journal number and the first and last 4 KiB, so a rewrite that puts the old
/// size and times back is a new file. Without a journal (FAT, USB sticks), a rewrite with the same size and times
/// that only differs between those two parts keeps its key: the accepted risk there.
/// Opens the file, which would download an online-only one.
pub fn content_key(path: &Path, version: u64) -> io::Result<u64> {
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    let mut ends = Vec::new();
    (&file).take(FINGERPRINT).read_to_end(&mut ends)?;
    file.seek(SeekFrom::Start(meta.file_size().saturating_sub(FINGERPRINT)))?;
    (&file).take(FINGERPRINT).read_to_end(&mut ends)?;
    let mut h = Sha256::new();
    h.update(cache_key(path, &meta, version).to_le_bytes());
    h.update(crate::win::file_usn(&file).map_or([0xff; 9], |usn| {
        let mut b = [0; 9];
        b[1..].copy_from_slice(&usn.to_le_bytes());
        b
    }));
    h.update(ends);
    Ok(u64::from_le_bytes(h.finalize()[..8].try_into().unwrap()))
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
    let mut known = load_cache(engine.version);
    let use_cache = use_cache && engine.rules_loaded;
    let (inspected, fresh) = (Mutex::new(Vec::new()), Mutex::new(Vec::new()));
    let listless = AtomicU64::new(0);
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
        // Every file has this reason, so only the first is named. The rest are counted below.
        if why == LIST_UNREADABLE && listless.fetch_add(1, Relaxed) > 0 {
            return;
        }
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
                let key = match content_key(path, engine.version) {
                    Ok(k) => k,
                    Err(e) => return give_up(path.into(), e.to_string()),
                };
                if use_cache && let Some(why) = known.get(&key) {
                    if !why.is_empty() {
                        return give_up(path.into(), why.clone());
                    }
                    p.cached.fetch_add(1, Relaxed);
                    return;
                }
                *p.current.lock().unwrap() = path.into();
                inspected.lock().unwrap().push(key);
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
    let more = listless.into_inner().saturating_sub(1);
    if more > 0 && let Some((_, why)) = p.reasons.lock().unwrap().iter_mut().find(|(_, why)| why == LIST_UNREADABLE) {
        *why += &format!(" (and {more} more files)");
    }
    // Whatever this scan found, an earlier clean result no longer counts.
    let outdated = inspected.into_inner().unwrap().iter().filter(|key| known.remove(key).is_some()).count();
    if engine.rules_loaded {
        known.extend(fresh.into_inner().unwrap());
    } else if outdated == 0 {
        // A fallback scan must never seed clean results for a later successful rules load, only take them away.
        return;
    }
    if let Ok(json) = serde_json::to_vec(&(engine.version, known)) {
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
    fn an_unreadable_hash_list_makes_the_scan_incomplete_and_a_missing_one_does_not() {
        use crate::engine::{LIST_UNREADABLE, compile, lists_readable, rules_path};
        use std::os::windows::fs::OpenOptionsExt;
        const CHILD: &str = "HOLDFAST_LIST_TEST";
        // The data folder comes from the environment, which all tests share, so this one runs again as its own process.
        let Some(root) = std::env::var_os(CHILD).map(PathBuf::from) else {
            let root = std::env::temp_dir().join(format!("holdfast-lists-{}", std::process::id()));
            std::fs::create_dir_all(&root).unwrap();
            let done = win::hidden(std::env::current_exe().unwrap())
                .args(["--exact", "scan::tests::an_unreadable_hash_list_makes_the_scan_incomplete_and_a_missing_one_does_not"])
                .env(CHILD, &root).env("HOLDFAST_DATA", root.join("data"))
                .output().unwrap();
            std::fs::remove_dir_all(&root).unwrap();
            assert!(done.status.success(), "{}{}", String::from_utf8_lossy(&done.stdout), String::from_utf8_lossy(&done.stderr));
            return;
        };
        let plain = root.join("plain.txt");
        std::fs::write(&plain, "ordinary text").unwrap();
        let pack: String = (0..1000).map(|i| format!("rule Fixture{i} {{ condition: false }}\n")).collect();
        std::fs::write(rules_path(), compile(&pack).0.serialize().unwrap()).unwrap();
        // The headline, and why files were not fully checked.
        let scan = || {
            let mut engine = Engine::load();
            // Never asked about plain text. Keeps a stopped ClamAV on this PC out of the result.
            engine.use_clam = true;
            let p = Progress::default();
            run(&engine, std::slice::from_ref(&plain), false, true, &p);
            let reasons: Vec<_> = p.reasons.lock().unwrap().iter().map(|(_, why)| why.clone()).collect();
            (p.summary(&engine).headline(), reasons)
        };
        let clean = ("No threats found".to_string(), vec![]);
        let incomplete = ("Scan incomplete".to_string(), vec![LIST_UNREADABLE.to_string()]);
        // Another program has it open and shares nothing.
        let hold = |list: &Path| std::fs::OpenOptions::new().read(true).share_mode(0).open(list).unwrap();

        assert_eq!(scan(), clean, "both lists are missing");
        let bad = store::data_dir().join("bad-hashes.txt");
        std::fs::write(&bad, store::hex(&Sha256::digest("ordinary text"))).unwrap();
        let held = hold(&bad);
        assert_eq!(scan(), incomplete);
        assert!(!lists_readable());
        drop(held);
        assert!(lists_readable());
        assert_eq!(scan().0, "1 item found", "the scan without the list left no result behind");
        std::fs::write(&bad, b"\xff\xfe").unwrap();
        assert_eq!(scan(), incomplete, "damaged");
        let more = root.join("more");
        std::fs::create_dir(&more).unwrap();
        for i in 0..5 {
            std::fs::write(more.join(format!("{i}.txt")), "ordinary text").unwrap();
        }
        let (engine, p) = (Engine::load(), Progress::default());
        run(&engine, &[more], false, true, &p);
        let reasons: Vec<_> = p.reasons.lock().unwrap().iter().map(|(_, why)| why.clone()).collect();
        assert_eq!(reasons, [format!("{LIST_UNREADABLE} (and 4 more files)")], "one line for all of them");
        assert_eq!(p.incomplete.load(Relaxed), 5, "and each still counts");
        std::fs::remove_file(&bad).unwrap();

        let allowed = store::data_dir().join("allowed.txt");
        std::fs::write(&allowed, "").unwrap();
        let held = hold(&allowed);
        assert_eq!(scan(), incomplete);
        drop(held);
        assert_eq!(scan(), clean);
        let _held = hold(&allowed);
        assert_eq!(scan().0, "Scan incomplete", "even when the file itself was clean before");
    }

    #[test]
    fn a_fresh_scan_takes_away_earlier_clean_results() {
        use crate::engine::{compile, rules_path};
        use std::os::windows::fs::OpenOptionsExt;
        const CHILD: &str = "HOLDFAST_STALE_TEST";
        // As its own process, for the same reason as the test above.
        let Some(root) = std::env::var_os(CHILD).map(PathBuf::from) else {
            let root = std::env::temp_dir().join(format!("holdfast-stale-{}", std::process::id()));
            std::fs::create_dir_all(&root).unwrap();
            let done = win::hidden(std::env::current_exe().unwrap())
                .args(["--exact", "scan::tests::a_fresh_scan_takes_away_earlier_clean_results"])
                .env(CHILD, &root).env("HOLDFAST_DATA", root.join("data"))
                .output().unwrap();
            std::fs::remove_dir_all(&root).unwrap();
            assert!(done.status.success(), "{}{}", String::from_utf8_lossy(&done.stdout), String::from_utf8_lossy(&done.stderr));
            return;
        };
        let mut pack: String = (0..1000).map(|i| format!("rule Fixture{i} {{ condition: false }}\n")).collect();
        pack += r#"rule Bad { meta: score = 100 strings: $a = "stale-fixture" condition: $a }"#;
        std::fs::write(rules_path(), compile(&pack).0.serialize().unwrap()).unwrap();
        let mut engine = Engine::load();
        engine.use_clam = false;
        let path = root.join("app.txt");
        let time = std::time::SystemTime::now();
        // Same size and dates, so only the content tells the two apart, not the size and times.
        let write = |text: &str| {
            let file = File::options().write(true).create(true).truncate(false).open(&path).unwrap();
            io::Write::write_all(&mut &file, text.as_bytes()).unwrap();
            file.set_modified(time).unwrap();
        };
        // Findings, unchanged since a clean scan, not fully checked.
        let scan = |engine: &Engine, use_cache| {
            let p = Progress::default();
            run(engine, std::slice::from_ref(&path), false, use_cache, &p);
            (p.findings.lock().unwrap().len(), p.cached.load(Relaxed), p.incomplete.load(Relaxed))
        };
        write("clean-fixture");
        assert_eq!(scan(&engine, true), (0, 0, 0));
        assert_eq!(scan(&engine, true), (0, 1, 0), "remembered");

        write("stale-fixture");
        assert_eq!(scan(&engine, false), (1, 0, 0));
        assert_eq!(scan(&engine, true), (1, 0, 0), "after a threat");

        write("clean-fixture");
        assert_eq!(scan(&engine, false), (0, 0, 0));
        let held = std::fs::OpenOptions::new().read(true).share_mode(0).open(&path).unwrap();
        assert_eq!(scan(&engine, false), (0, 0, 1));
        drop(held);
        // The change journal shows the file is the one scanned clean above, so a lock in between changes nothing.
        assert_eq!(scan(&engine, true), (0, 1, 0), "unchanged since its clean scan");
        engine.rules_loaded = false;
        scan(&engine, false);
        engine.rules_loaded = true;
        assert_eq!(scan(&engine, true), (0, 0, 0), "after a scan without the rules");
    }

    #[test]
    fn content_key_changes_for_any_rewrite_with_the_same_size_and_times() {
        let path = std::env::temp_dir().join(format!("holdfast-ends-{}", std::process::id()));
        let time = std::time::SystemTime::now();
        // One file throughout, so the created date stays the same as well.
        let mut file = File::create(&path).unwrap();
        let mut key_with_change_at = |at: Option<usize>| {
            use std::io::Write;
            let mut data = vec![b'a'; 12 << 10];
            if let Some(at) = at {
                data[at] = b'b';
            }
            file.rewind().unwrap();
            file.write_all(&data).unwrap();
            file.set_modified(time).unwrap();
            content_key(&path, 1).unwrap()
        };
        let same = key_with_change_at(None);
        assert_eq!(content_key(&path, 1).unwrap(), same, "reading alone keeps the key");
        for at in [0, 4095, 8192, 12287] {
            assert_ne!(key_with_change_at(Some(at)), same, "byte {at}");
        }
        // The temp folder is on the NTFS system drive, where the change journal catches the middle too.
        for at in [4096, 8191] {
            assert_ne!(key_with_change_at(Some(at)), same, "byte {at} in the middle");
        }
        assert_ne!(content_key(&path, 2).unwrap(), key_with_change_at(None), "new definitions");
        drop(file);
        std::fs::remove_file(&path).unwrap();
        assert!(content_key(&path, 1).is_err());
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
