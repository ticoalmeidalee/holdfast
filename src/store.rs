//! Where Holdfast keeps its files, and crash-safe ways to write them.
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn data_dir() -> PathBuf {
    let dir = std::env::var_os("HOLDFAST_DATA").map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(std::env::var_os("LOCALAPPDATA").expect("LOCALAPPDATA is not set")).join("Holdfast")
    });
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Write to an exclusive temp file (`create_new`), flush to disk, then rename, so a crash never leaves half a file
/// and a pre-planted temp path can never be truncated or redirected.
pub fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    static N: AtomicU32 = AtomicU32::new(0);
    let pid = std::process::id();
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    let mut created = None;
    for attempt in 0..32u32 {
        let seq = N.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("tmp-{pid}-{nanos:09x}-{seq}-{attempt}"));
        match OpenOptions::new().write(true).create_new(true).open(&tmp) {
            Ok(f) => {
                created = Some((tmp, f));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let (tmp, mut f) = created.ok_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "could not create unique temp file"))?;
    let result = (|| {
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

pub type Hash = [u8; 32];

pub fn hex(h: &[u8]) -> String {
    h.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every standalone 64-digit hex token is a SHA-256, so plain lists and CSV exports both work.
pub fn parse_hashes(text: &str) -> HashSet<Hash> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|t| std::array::from_fn(|i| u8::from_str_radix(&t[i * 2..i * 2 + 2], 16).unwrap()))
        .collect()
}

pub fn load_hashes(name: &str) -> HashSet<Hash> {
    fs::read_to_string(data_dir().join(name)).map(|t| parse_hashes(&t)).unwrap_or_default()
}

pub fn add_hashes(name: &str, new: impl IntoIterator<Item = Hash>) -> io::Result<usize> {
    let mut all = load_hashes(name);
    all.extend(new);
    let text: String = all.iter().map(|h| hex(h) + "\n").collect();
    write_atomic(&data_dir().join(name), text.as_bytes())?;
    Ok(all.len())
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Event {
    pub time: u64,
    /// "blocked", "warning" or "info"
    pub kind: String,
    pub text: String,
}

pub fn log_event(kind: &str, text: impl Into<String>) {
    let path = data_dir().join("events.jsonl");
    if fs::metadata(&path).is_ok_and(|m| m.len() > 2_000_000) {
        let _ = fs::rename(&path, path.with_extension("old.jsonl"));
    }
    let event = Event { time: now(), kind: kind.into(), text: text.into() };
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = f.write_all((serde_json::to_string(&event).unwrap() + "\n").as_bytes());
    }
}

/// Newest first.
pub fn recent_events(max: usize) -> Vec<Event> {
    let text = fs::read_to_string(data_dir().join("events.jsonl")).unwrap_or_default();
    text.lines().rev().filter_map(|l| serde_json::from_str(l).ok()).take(max).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hashes_are_read_from_csv_and_nothing_else_is() {
        let sha256 = "ab".repeat(32);
        let sha3_384 = "cd".repeat(48);
        let csv = format!("\"2026-01-01\", \"{sha256}\", \"{}\", \"{sha3_384}\"\n# note", "ef".repeat(16));
        assert_eq!(parse_hashes(&csv), HashSet::from([[0xab; 32]]));
    }
}
