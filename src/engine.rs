//! Decides whether one file is malware: known-bad hashes, YARA rules, then ClamAV when installed.
use crate::store::{self, Hash};
use crate::{clam, win};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::File;
use std::io::{Cursor, Read};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};
use yara_x::{Compiler, MetaValue, Rules, Scanner};

/// Use the same minimum for loading a pack as for accepting an update.
pub const MIN_RULES: usize = 1000;
/// Bigger files are only checked against the hash list.
const MAX_FILE: u64 = 128 << 20;
/// Zip-bomb limits for one archive, nested archives included.
const MAX_UNPACKED: u64 = 256 << 20;
const MAX_ENTRIES: usize = 10_000;
const MAX_DEPTH: u32 = 3;

/// Patterns are in hex so this source and the .exe do not trip other scanners or Holdfast itself.
const BUILTIN: &str = r#"
rule Holdfast_Test_File {
  meta: score = 100
  strings: $a = { 48 4F 4C 44 46 41 53 54 2D 48 41 52 4D 4C 45 53 53 2D 54 45 53 54 }
  condition: $a at 0
}
rule EICAR_Test_File {
  meta: score = 100
  strings: $a = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 }
  condition: $a at 0
}"#;

pub use holdfast_core::test_file_content;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Suspicious,
    Malicious,
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub path: PathBuf,
    pub threat: String,
    pub level: Level,
    pub sha256: Hash,
}

/// Limits that give the same answer for the same file, so a repeat scan need not spend the time again.
pub const TOO_BIG: &str = "over 128 MB, only checked against known hashes";
pub const TOO_COMPLEX: &str = "too large or complex for ClamAV to check fully";
pub const LIST_UNREADABLE: &str = "a hash list could not be read";

const BAD_LIST: &str = "bad-hashes.txt";
const ALLOWED_LIST: &str = "allowed.txt";

#[derive(Debug)]
pub enum Verdict {
    Clean,
    Found(Finding),
    /// Not fully checked. Never reported as clean.
    Incomplete(String),
}

pub struct Engine {
    pub domains: crate::web::Domains,
    rules: Rules,
    bad: HashSet<Hash>,
    allowed: HashSet<Hash>,
    pub rule_count: usize,
    pub rules_loaded: bool,
    /// False when a hash list exists but could not be read. A missing list is just empty.
    pub lists_loaded: bool,
    pub use_clam: bool,
    /// Changes whenever detection data changes, which invalidates cached results.
    pub version: u64,
}

pub fn rules_path() -> PathBuf {
    store::data_dir().join("rules.bin")
}

/// Returns the compiled rules and how many source rules this YARA version rejected.
pub fn compile(pack: &str) -> (Rules, usize) {
    let mut c = Compiler::new();
    c.relaxed_re_syntax(true);
    c.add_source(BUILTIN).expect("built-in rules are valid");
    c.new_namespace("pack");
    // An error covers only the rules it names. The valid ones are kept.
    let _ = c.add_source(pack);
    let rejected = c.errors().len();
    (c.build(), rejected)
}

fn stamp(path: &Path) -> (u64, u64) {
    let Ok(m) = path.metadata() else { return (0, 0) };
    let t = m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok());
    (m.len(), t.map_or(0, |t| t.as_nanos() as u64))
}

pub fn definitions_version() -> u64 {
    let dir = store::data_dir();
    let files = [rules_path(), crate::web::path(), dir.join(BAD_LIST), dir.join(ALLOWED_LIST)];
    let mut h = Sha256::new();
    for p in files.into_iter().chain(clam::database_files()) {
        let (len, time) = stamp(&p);
        h.update(len.to_le_bytes());
        h.update(time.to_le_bytes());
    }
    u64::from_le_bytes(h.finalize()[..8].try_into().unwrap())
}

pub fn lists_readable() -> bool {
    [BAD_LIST, ALLOWED_LIST].iter().all(|name| store::read_list(name).is_ok())
}

impl Engine {
    #[cfg(test)]
    pub(crate) fn with_test_hashes(samples: &[&str]) -> Self {
        Self {
            domains: Default::default(),
            rules: compile("").0,
            bad: samples.iter().map(|s| Sha256::digest(s.as_bytes()).into()).collect(),
            allowed: HashSet::new(),
            rule_count: 0,
            rules_loaded: true,
            lists_loaded: true,
            use_clam: false,
            version: 1,
        }
    }

    pub fn load() -> Self {
        let version = definitions_version();
        let rules = std::fs::read(rules_path()).ok().and_then(|b| Rules::deserialize(b).ok())
            .filter(|r| r.iter().len() >= MIN_RULES);
        let rules_loaded = rules.is_some();
        let rules = rules.unwrap_or_else(|| compile("").0);
        let use_clam = clam::is_ready();
        let mut lists_loaded = true;
        let mut list = |name| {
            store::read_list(name).unwrap_or_else(|e| {
                store::log_event("warning", format!("The hash list {name} could not be read and is not in use, so no file can be fully checked: {e}"));
                lists_loaded = false;
                HashSet::new()
            })
        };
        let (bad, allowed) = (list(BAD_LIST), list(ALLOWED_LIST));
        Self {
            domains: crate::web::load_domains(),
            rule_count: rules.iter().len(),
            rules_loaded,
            rules,
            lists_loaded,
            bad,
            allowed,
            use_clam,
            version: version ^ use_clam as u64,
        }
    }

    pub fn scanner(&self) -> Scanner<'_> {
        let mut s = Scanner::new(&self.rules);
        s.set_timeout(Duration::from_secs(20));
        s
    }

    pub fn scan_file(&self, scanner: &mut Scanner, path: &Path) -> Verdict {
        match contain(|| self.try_scan(scanner, path).unwrap_or_else(|e| Verdict::Incomplete(e.to_string()))) {
            Verdict::Found(f) => Verdict::Found(f),
            // Also replaces the reasons that get cached: a lock leaves `version` as it is, so they would outlive it.
            _ if !self.lists_loaded => Verdict::Incomplete(LIST_UNREADABLE.into()),
            verdict => verdict,
        }
    }

    fn try_scan(&self, scanner: &mut Scanner, path: &Path) -> std::io::Result<Verdict> {
        let mut file = File::open(path)?;
        let size = file.metadata()?.len();
        let found = |threat: String, level, sha256| {
            Verdict::Found(Finding { path: path.into(), threat, level: settle(path, level), sha256 })
        };
        if size > MAX_FILE {
            let too_big = Verdict::Incomplete(TOO_BIG.into());
            if self.bad.is_empty() {
                return Ok(too_big);
            }
            let mut h = Sha256::new();
            std::io::copy(&mut file, &mut h)?;
            let sha: Hash = h.finalize().into();
            return Ok(if self.bad.contains(&sha) && !self.allowed.contains(&sha) {
                found("Known malware (hash)".into(), Level::Malicious, sha)
            } else {
                too_big
            });
        }
        let mut data = Vec::with_capacity(size as usize);
        file.take(MAX_FILE).read_to_end(&mut data)?;
        let sha: Hash = Sha256::digest(&data).into();
        if self.allowed.contains(&sha) {
            return Ok(Verdict::Clean);
        }
        let mut incomplete = None;
        let mut budget = Budget { bytes: MAX_UNPACKED, entries: MAX_ENTRIES };
        let mut hit = self.scan_bytes(scanner, &data, sha, 0, &mut budget, &mut incomplete);
        if hit.is_none()
            && let Some(ext) = path.extension().and_then(|e| e.to_str())
            && ["ps1", "psm1", "cmd", "bat", "vbs", "js", "wsf", "hta", "url", "html", "htm", "py", "eml"]
                .contains(&ext.to_ascii_lowercase().as_str())
        {
            // Lossy decode plus NUL stripping: listed domains are found in non-UTF-8
            // scripts too, so the check never silently skips.
            let text = String::from_utf8_lossy(&data);
            if let Some(domain) = self.domains.find(&text) {
                hit = Some((format!("Listed web domain: {domain}"), Level::Suspicious, false));
            }
        }
        // Broad rules sometimes hit well-known signed software. Report those, don't remove them.
        if let Some((_, level @ Level::Malicious, by_rule)) = &mut hit
            && *by_rule
            && win::is_signed(path)
        {
            *level = Level::Suspicious;
        }
        // ClamAV can need many seconds per file, so programs from a trusted publisher skip it.
        if self.use_clam
            && hit.as_ref().is_none_or(|h| h.1 < Level::Malicious)
            && is_risky(path, &data)
            && !(data.starts_with(b"MZ") && win::is_signed(path))
        {
            match clam::scan(&data) {
                Ok(Some((name, level))) if hit.as_ref().is_none_or(|h| h.1 < level) => hit = Some((name, level, false)),
                Ok(_) => {}
                Err(e) => incomplete = Some(e.to_string()),
            }
        }
        Ok(match (hit, incomplete) {
            (Some((threat, level, _)), _) => found(threat, level, sha),
            (None, Some(why)) => Verdict::Incomplete(why),
            (None, None) => Verdict::Clean,
        })
    }

    /// Returns the worst hit as (name, level, came from a rule).
    fn scan_bytes(
        &self,
        scanner: &mut Scanner,
        data: &[u8],
        sha: Hash,
        depth: u32,
        budget: &mut Budget,
        incomplete: &mut Option<String>,
    ) -> Option<(String, Level, bool)> {
        if self.bad.contains(&sha) {
            return Some(("Known malware (hash)".into(), Level::Malicious, false));
        }
        // An app's own update package can match a rule. Unpacked, the program is judged by its signature too.
        let certain = if depth == 0 { 75 } else { 90 };
        let mut worst: Option<(String, Level, bool)> = None;
        match scanner.scan(data) {
            Ok(results) => {
                for rule in results.matching_rules() {
                    let score = rule.metadata().find_map(|(k, v)| match v {
                        MetaValue::Integer(n) if k == "score" => Some(n),
                        _ => None,
                    });
                    let level = if score.unwrap_or(0) >= certain { Level::Malicious } else { Level::Suspicious };
                    if worst.as_ref().is_none_or(|w| level > w.1) {
                        worst = Some((rule.identifier().into(), level, true));
                    }
                }
            }
            Err(e) => *incomplete = Some(e.to_string()),
        }
        if worst.as_ref().is_some_and(|w| w.1 == Level::Malicious) {
            return worst;
        }
        if !data.starts_with(b"PK\x03\x04") {
            // Prefixed archives (self-extracting, embedded) are not opened; record the
            // gap so the verdict never claims a check that did not run.
            if data.windows(4).any(|w| w == b"PK\x03\x04") {
                *incomplete = Some("archive-like data not checked".into());
            }
            return worst;
        }
        if depth == MAX_DEPTH {
            *incomplete = Some("archive nested too deeply".into());
            return worst;
        }
        let Ok(mut zip) = zip::ZipArchive::new(Cursor::new(data)) else {
            *incomplete = Some("damaged archive".into());
            return worst;
        };
        for i in 0..zip.len() {
            if budget.entries == 0 || budget.bytes == 0 {
                *incomplete = Some("archive too large to unpack fully".into());
                break;
            }
            budget.entries -= 1;
            let mut inner = Vec::new();
            let Ok(entry) = zip.by_index(i) else {
                *incomplete = Some("archive has locked or unsupported files".into());
                continue;
            };
            let name = entry.name().map(|n| n.into_owned()).unwrap_or_else(|_| "a file".into());
            // The size in the header can lie, so the read itself is capped.
            if entry.take(budget.bytes).read_to_end(&mut inner).is_err() {
                *incomplete = Some("damaged archive".into());
                continue;
            }
            budget.bytes -= inner.len() as u64;
            if budget.bytes == 0 {
                *incomplete = Some("archive too large to unpack fully".into());
            }
            let inner_sha: Hash = Sha256::digest(&inner).into();
            // Office files hold hundreds of images and XML parts. ClamAV still checks the archive as a whole.
            if !is_risky(Path::new(&name), &inner) && !self.bad.contains(&inner_sha) {
                continue;
            }
            if let Some((threat, level, rule)) = self.scan_bytes(scanner, &inner, inner_sha, depth + 1, budget, incomplete)
                && worst.as_ref().is_none_or(|w| level > w.1)
            {
                worst = Some((format!("{threat} in {name}"), level, rule));
                if level == Level::Malicious {
                    break;
                }
            }
        }
        worst
    }
}

/// A file built to crash a parser must not take the guard down with it.
fn contain(scan: impl FnOnce() -> Verdict) -> Verdict {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(scan))
        .unwrap_or_else(|_| Verdict::Incomplete("the scanner failed on this file".into()))
}

struct Budget {
    bytes: u64,
    entries: usize,
}

/// Deleting a Windows file on a false alarm can stop the PC from starting, so those are only reported.
fn settle(path: &Path, level: Level) -> Level {
    if win::starts_with_ignore_case(path, &win::windows_dir()) { Level::Suspicious } else { level }
}

const RISKY_EXT: &[&str] = &[
    "exe", "dll", "scr", "com", "sys", "cpl", "ocx", "msi", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse",
    "wsf", "wsh", "hta", "lnk", "url", "jar", "py", "chm", "iso", "img", "vhd", "vhdx", "one", "reg", "html", "htm",
    "svg", "rtf", "eml", "sct", "inf",
];
const RISKY_MAGIC: &[&[u8]] = &[
    b"MZ", b"PK\x03\x04", b"%PDF", b"\xD0\xCF\x11\xE0", b"7z\xBC\xAF", b"Rar!", b"\x1F\x8B", b"MSCF", b"\x7FELF",
    b"{\\rtf", b"L\0\0\0\x01\x14\x02", b"HOLDFAST-", b"X5O!",
];

/// Files that can carry or start code. The guard and ClamAV skip everything else for speed.
pub fn is_risky(path: &Path, head: &[u8]) -> bool {
    let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    RISKY_EXT.contains(&ext.as_str()) || RISKY_MAGIC.iter().any(|m| head.starts_with(m))
}

/// Online-only OneDrive files: opening one would download it.
pub fn is_cloud_only(meta: &std::fs::Metadata) -> bool {
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_OPEN: u32 = 0x40000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x400000;
    meta.file_attributes() & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn engine() -> Engine {
        let pack = r#"rule Weak { meta: score = 60 strings: $a = "weak-marker" condition: $a }
                      rule Usual { meta: score = 75 strings: $a = "usual-marker" condition: $a }
                      rule Broken { condition: nonsense }"#;
        let (rules, rejected) = compile(pack);
        assert_eq!(rejected, 1);
        let bad = HashSet::from([Sha256::digest(b"known bad").into()]);
        Engine { domains: Default::default(), rule_count: 3, rules_loaded: true, lists_loaded: true, rules, bad, allowed: HashSet::new(), use_clam: false, version: 0 }
    }
    fn zip_of(name: &str, data: &[u8]) -> Vec<u8> {
        let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
        z.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(data).unwrap();
        z.finish().unwrap().into_inner()
    }
    fn check(e: &Engine, data: &[u8]) -> (Option<(String, Level)>, Option<String>) {
        let mut why = None;
        let mut b = Budget { bytes: 1 << 20, entries: 100 };
        let hit = e.scan_bytes(&mut e.scanner(), data, Sha256::digest(data).into(), 0, &mut b, &mut why);
        (hit.map(|h| (h.0, h.1)), why)
    }

    #[test]
    fn detects_by_rule_hash_and_score() {
        let e = engine();
        // The industry-standard EICAR test string, in halves so it never sits whole on disk.
        let eicar = [r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR", "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"].concat();
        assert_eq!(check(&e, eicar.as_bytes()).0, Some(("EICAR_Test_File".into(), Level::Malicious)));
        assert_eq!(check(&e, test_file_content().as_bytes()).0.unwrap().1, Level::Malicious);
        assert_eq!(check(&e, b"known bad").0.unwrap().1, Level::Malicious);
        assert_eq!(check(&e, b"a weak-marker").0.unwrap().1, Level::Suspicious);
        assert_eq!(check(&e, b"hello"), (None, None));
    }

    #[test]
    fn looks_inside_nested_zips() {
        let e = engine();
        let nested = zip_of("inner.zip", &zip_of("run.exe", test_file_content().as_bytes()));
        let (threat, level) = check(&e, &nested).0.unwrap();
        assert_eq!(level, Level::Malicious);
        assert!(threat.contains("run.exe") && threat.contains("inner.zip"));
    }

    #[test]
    fn an_ordinary_rule_match_inside_an_archive_is_only_a_warning() {
        let e = engine();
        assert_eq!(check(&e, b"usual-marker").0.unwrap().1, Level::Malicious);
        assert_eq!(check(&e, &zip_of("run.exe", b"usual-marker")).0.unwrap().1, Level::Suspicious);
        assert_eq!(check(&e, &zip_of("run.exe", b"known bad")).0.unwrap().1, Level::Malicious);
    }

    #[test]
    fn zip_bombs_are_incomplete_not_clean() {
        let e = engine();
        let mut deep = b"x".to_vec();
        for _ in 0..6 {
            deep = zip_of("a.zip", &deep);
        }
        assert!(check(&e, &deep).1.is_some());
        let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for n in ["a", "b"] {
            z.start_file(n, zip::write::SimpleFileOptions::default()).unwrap();
            z.write_all(&vec![0; 2 << 20]).unwrap();
        }
        assert!(check(&e, &z.finish().unwrap().into_inner()).1.is_some());
    }

    #[test]
    fn a_cut_off_last_entry_is_incomplete() {
        assert!(check(&engine(), &zip_of("only", &vec![0; 2 << 20])).1.is_some());
    }

    #[test]
    fn a_crashing_parser_is_incomplete() {
        assert!(matches!(contain(|| panic!("hostile file")), Verdict::Incomplete(_)));
    }

    #[test]
    fn windows_files_are_never_removed() {
        assert_eq!(settle(&win::windows_dir().join("SYSTEM32\\a.dll"), Level::Malicious), Level::Suspicious);
        assert_eq!(settle(Path::new("C:\\WindowsFake\\a.dll"), Level::Malicious), Level::Malicious);
    }
}
