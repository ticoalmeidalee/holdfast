//! Offline on-demand checks for the native Apple client. No execution or extraction.
use crate::{Domains, Hash, parse_hashes, test_file_content};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ffi::{CStr, c_char};
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;

const FILE_LIMIT: u64 = 32 << 20;
const LIST_LIMIT: u64 = 16 << 20;
type Result<T> = std::result::Result<T, &'static str>;

fn read(path: &str, limit: u64) -> Result<Vec<u8>> {
    let p = Path::new(path);
    if !p.symlink_metadata().is_ok_and(|m| m.is_file()) {
        return Err("Choose a local regular file. Links and folders are skipped.");
    }
    let file = File::open(p).map_err(|_| "The file could not be opened.")?;
    let meta = file
        .metadata()
        .map_err(|_| "File information is unavailable.")?;
    if !meta.is_file() || meta.len() > limit {
        return Err("Size limit exceeded. Files can be up to 32 MiB and lists up to 16 MiB.");
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "The file could not be read completely.")?;
    if bytes.len() as u64 != meta.len() {
        return Err("File size changed. Scan it again.");
    }
    Ok(bytes)
}

fn list(path: &str) -> Result<String> {
    let content =
        String::from_utf8(read(path, LIST_LIMIT)?).map_err(|_| "Choose a UTF-8 text list.")?;
    if content.lines().take(250_001).count() > 250_000 {
        return Err("List exceeds 250,000 lines.");
    }
    Ok(content)
}

fn hashes(path: &str) -> Result<HashSet<Hash>> {
    let values = parse_hashes(&list(path)?);
    if values.is_empty() {
        return Err("No SHA-256 hashes found.");
    }
    Ok(values)
}

fn valid_host(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|s| {
            (1..=63).contains(&s.len())
                && !s.starts_with('-')
                && !s.ends_with('-')
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn domains(path: &str) -> Result<Domains> {
    let source = list(path)?;
    let source = source.trim_start_matches('\u{feff}');
    if source.lines().map(str::trim).any(|line| {
        !line.is_empty() && !line.starts_with('#') && (!valid_host(line) || line.ends_with('.'))
    }) {
        return Err("Use one ASCII domain per line, without schemes or paths.");
    }
    Domains::parse(source).map_err(|_| "No usable domains found.")
}

struct Budget {
    entries: usize,
    remaining: u64,
}

/// EICAR prefix in hex bytes so source and binaries never trip other scanners.
const EICAR_PREFIX: &[u8] = &[
    0x58, 0x35, 0x4F, 0x21, 0x50, 0x25, 0x40, 0x41, 0x50, 0x5B, 0x34, 0x5C, 0x50, 0x5A, 0x58, 0x35,
    0x34, 0x28, 0x50, 0x5E, 0x29, 0x37, 0x43, 0x43, 0x29, 0x37, 0x7D, 0x24, 0x45, 0x49, 0x43, 0x41,
    0x52,
];

fn inspect(
    bytes: &[u8],
    bad: &HashSet<Hash>,
    sites: &Domains,
    depth: u8,
    budget: &mut Budget,
) -> Result<Option<String>> {
    if bytes.starts_with(test_file_content().as_bytes()) {
        return Ok(Some("Harmless Holdfast test marker detected.".into()));
    }
    if bytes.starts_with(EICAR_PREFIX) {
        return Ok(Some("Harmless EICAR antivirus test file detected.".into()));
    }
    if !bad.is_empty() && bad.contains(&Hash::from(Sha256::digest(bytes))) {
        return Ok(Some("SHA-256 matches your blocklist.".into()));
    }
    if !sites.is_empty()
        && let Ok(text) = std::str::from_utf8(bytes)
        && let Some(hit) = sites.find(text)
    {
        return Ok(Some(format!("Contains a link to a listed domain: {hit}")));
    }
    if !bytes.starts_with(b"PK\x03\x04") {
        return Ok(None);
    }
    if depth >= 3 {
        return Err("ZIP nesting exceeds three levels.");
    }
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|_| "Damaged or unsupported ZIP archive.")?;
    let mut gap = None;
    for index in 0..zip.len() {
        if budget.entries == 0 {
            return Err("ZIP entry limit reached.");
        }
        budget.entries -= 1;
        let Ok(entry) = zip.by_index(index) else {
            gap = Some("Locked or unsupported ZIP entry.");
            continue;
        };
        let mut member = Vec::new();
        let read = entry.take(budget.remaining + 1).read_to_end(&mut member);
        budget.remaining = budget
            .remaining
            .checked_sub(member.len() as u64)
            .ok_or("ZIP contents exceed 32 MiB.")?;
        if read.is_err() {
            gap = Some("Damaged ZIP entry.");
            continue;
        }
        match inspect(&member, bad, sites, depth + 1, budget) {
            Ok(Some(hit)) => return Ok(Some(format!("Inside ZIP: {hit}"))),
            Err(e) => gap = Some(e),
            Ok(None) => {}
        }
    }
    if let Some(why) = gap {
        Err(why)
    } else {
        Ok(None)
    }
}

fn counts(h: usize, d: usize) -> String {
    format!(
        "{h} {} · {d} {}",
        if h == 1 { "hash" } else { "hashes" },
        if d == 1 { "domain" } else { "domains" }
    )
}

fn check(mode: i32, input: &str, h: &str, d: &str) -> Result<(i32, String)> {
    match mode {
        0 => {
            let data = read(input, FILE_LIMIT)?;
            let hashes = if h.is_empty() {
                Ok(HashSet::new())
            } else {
                hashes(h)
            };
            let domains = if d.is_empty() {
                Ok(Domains::default())
            } else {
                domains(d)
            };
            // One bad list must not hide a hit from the other.
            let mut budget = Budget {
                entries: 4096,
                remaining: FILE_LIMIT,
            };
            let missing = hashes.is_err() || domains.is_err();
            let bad = hashes.unwrap_or_default();
            let sites = domains.unwrap_or_default();
            if let Some(hit) = inspect(&data, &bad, &sites, 0, &mut budget)? {
                return Ok((1, hit));
            }
            if missing {
                return Err("A configured list could not be loaded. Import it again.");
            }
            if bad.is_empty() {
                return Err("No hash list. Import SHA-256 indicators to check files.");
            }
            Ok((
                0,
                if sites.is_empty() {
                    "No SHA-256 match. No domain list loaded."
                } else {
                    "No match in the loaded lists."
                }
                .into(),
            ))
        }
        1 => {
            if !valid_host(input) {
                return Err("Enter a valid web host.");
            }
            if d.is_empty() {
                return Err("Import a domain list to check links.");
            }
            match domains(d)?.is_blocked(input) {
                Some(site) => Ok((1, format!("Listed domain: {site}"))),
                None => Ok((0, "No match in your domain list.".into())),
            }
        }
        2 => Ok((0, format!("SHA-256 entries: {}", hashes(input)?.len()))),
        3 => Ok((0, format!("Listed domains: {}", domains(input)?.len()))),
        4 => {
            let nh = if h.is_empty() { 0 } else { hashes(h)?.len() };
            let nd = if d.is_empty() { 0 } else { domains(d)?.len() };
            Ok((if nh + nd == 0 { 2 } else { 0 }, counts(nh, nd)))
        }
        _ => Err("Unknown check requested."),
    }
}

/// Run a read-only check. See Bridge.h for the mode and result codes.
///
/// # Safety
/// Each input must be a readable NUL-terminated string for this call. The caller must
/// supply a separate writable buffer of at least capacity bytes, with no concurrent access.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn hf_check(
    mode: i32,
    input: *const c_char,
    hashes_path: *const c_char,
    domains_path: *const c_char,
    message: *mut c_char,
    capacity: usize,
) -> i32 {
    if message.is_null() || capacity == 0 {
        return 2;
    }
    let result = std::panic::catch_unwind(|| {
        let text = |p: *const c_char| {
            if p.is_null() {
                return Err("Missing input.");
            }
            // SAFETY: callers provide live C strings, checked above for null.
            unsafe { CStr::from_ptr(p) }
                .to_str()
                .map_err(|_| "Expected UTF-8.")
        };
        check(mode, text(input)?, text(hashes_path)?, text(domains_path)?)
    })
    .unwrap_or(Err("Scanner stopped unexpectedly."));
    let (status, detail) = result.unwrap_or_else(|why| (2, why.into()));
    let n = detail.floor_char_boundary(detail.len().min(capacity - 1));
    // SAFETY: n < capacity and the owned message cannot overlap the caller's buffer.
    unsafe {
        std::ptr::copy_nonoverlapping(detail.as_ptr(), message.cast(), n);
        message.add(n).write(0);
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_eicar_prefix_in_memory_without_touching_disk() {
        let mut budget = Budget {
            entries: 8,
            remaining: 1024,
        };
        let hit = inspect(EICAR_PREFIX, &HashSet::new(), &Domains::default(), 0, &mut budget).unwrap();
        assert!(hit.is_some_and(|m| m.contains("EICAR")));
    }
}
