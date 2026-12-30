//! Moves threats out of harm's way, reversibly. One vault file holds a JSON header line and the scrambled content.
use crate::engine::Finding;
use crate::store::{self, Hash};
use crate::win;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;
use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_GENERIC_READ};

#[derive(Serialize, Deserialize, Clone)]
pub struct Item {
    pub path: PathBuf,
    pub threat: String,
    pub sha256: Hash,
    pub time: u64,
    // Older vault entries did not record this. Preserve their cleanup on restore.
    firewall_requested: Option<bool>,
    #[serde(skip)]
    pub id: String,
}

fn dir() -> PathBuf {
    let d = store::data_dir().join("quarantine");
    let _ = fs::create_dir_all(&d);
    d
}

/// Not secrecy: it only stops the stored copy from running or being detected again.
fn scramble(data: &mut [u8]) {
    data.iter_mut().for_each(|b| *b ^= 0xA7);
}

pub fn add(f: &Finding) -> io::Result<()> {
    add_with_firewall(f, false)
}

pub fn add_with_firewall(f: &Finding, firewall_requested: bool) -> io::Result<()> {
    // Readers and deletion are allowed but writers are not, so what is stored is exactly what is removed.
    const SHARE_READ_DELETE: u32 = 1 | 4;
    let mut held = OpenOptions::new()
        .access_mode(FILE_GENERIC_READ | DELETE)
        .share_mode(SHARE_READ_DELETE)
        .open(&f.path)?;
    let mut data = Vec::new();
    held.read_to_end(&mut data)?;
    if Hash::from(Sha256::digest(&data)) != f.sha256 {
        return Err(io::Error::other("the file changed after it was scanned, scan it again"));
    }
    let time = store::now();
    let item = Item {
        path: f.path.clone(), threat: f.threat.clone(), sha256: f.sha256, time,
        firewall_requested: Some(firewall_requested), id: String::new(),
    };
    scramble(&mut data);
    let mut vault = serde_json::to_vec(&item)?;
    vault.push(b'\n');
    vault.append(&mut data);
    // The path is part of the name, so two copies of one threat keep separate vault files.
    let name = Sha256::digest(f.path.to_string_lossy().as_bytes());
    let dest = dir().join(format!("{time}-{}-{}.vault", &store::hex(&f.sha256)[..12], &store::hex(&name)[..8]));
    store::write_atomic(&dest, &vault)?;
    // Not by path: a swapped folder link could point the service, which may delete anything, at another file.
    if let Err(e) = win::delete_open(&held) {
        let _ = fs::remove_file(&dest);
        return Err(io::Error::new(e.kind(), format!("could not remove the file: {e}")));
    }
    Ok(())
}

pub fn list() -> Vec<Item> {
    let mut items: Vec<Item> = fs::read_dir(dir())
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "vault"))
        .filter_map(|e| {
            let mut line = String::new();
            BufReader::new(File::open(e.path()).ok()?).read_line(&mut line).ok()?;
            let mut item: Item = serde_json::from_str(&line).ok()?;
            item.id = e.file_name().to_string_lossy().into();
            Some(item)
        })
        .collect();
    items.sort_by_key(|i| std::cmp::Reverse(i.time));
    items
}

/// Puts the file back and trusts that exact content from now on.
pub fn restore(item: &Item) -> io::Result<()> {
    let vault = dir().join(&item.id);
    let mut r = BufReader::new(File::open(&vault)?);
    r.skip_until(b'\n')?;
    let mut data = Vec::new();
    r.read_to_end(&mut data)?;
    scramble(&mut data);
    if Hash::from(Sha256::digest(&data)) != item.sha256 {
        return Err(io::Error::other("the stored copy is damaged"));
    }
    if let Some(parent) = item.path.parent() {
        fs::create_dir_all(parent)?;
    }
    // create_new: never overwrite something that has since taken this name.
    let mut out = OpenOptions::new().write(true).create_new(true).open(&item.path)?;
    // Trusted before the content lands, or the guard would take it straight back.
    let written = store::add_hashes("allowed.txt", [item.sha256]).and_then(|_| {
        out.write_all(&data)?;
        out.sync_all()
    });
    drop(out);
    if let Err(e) = written {
        let _ = fs::remove_file(&item.path);
        return Err(e);
    }
    if item.firewall_requested.unwrap_or(true) {
        crate::firewall::remove(&item.path);
    }
    fs::remove_file(vault)
}

pub fn delete(item: &Item) -> io::Result<()> {
    fs::remove_file(dir().join(&item.id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Level;

    #[test]
    fn round_trip_and_refusals() {
        let root = std::env::temp_dir().join(format!("holdfast-test-{}", std::process::id()));
        // SAFETY: the only test that touches the environment or the data folder.
        unsafe { std::env::set_var("HOLDFAST_DATA", root.join("data")) };
        let path = root.join("sample.bin");
        fs::create_dir_all(&root).unwrap();
        fs::write(&path, b"line one\nline two").unwrap();
        let sha256: Hash = Sha256::digest(b"line one\nline two").into();
        let f = Finding { path: path.clone(), threat: "T".into(), level: Level::Malicious, sha256 };

        assert!(add(&Finding { sha256: [0; 32], ..f.clone() }).is_err());
        assert!(path.exists(), "a file that changed since the scan is left alone");

        let writer = OpenOptions::new().append(true).open(&path).unwrap();
        assert!(add(&f).is_err(), "a file still being written is not taken");
        assert!(path.exists() && list().is_empty());
        drop(writer);

        add(&f).unwrap();
        assert!(!path.exists());
        let item = list().remove(0);
        assert_eq!(item.firewall_requested, Some(false));
        let mut legacy = serde_json::to_value(&item).unwrap();
        legacy.as_object_mut().unwrap().remove("firewall_requested");
        assert_eq!(serde_json::from_value::<Item>(legacy).unwrap().firewall_requested, None);
        let raw = fs::read(dir().join(&item.id)).unwrap();
        assert!(!raw.windows(8).any(|w| w == b"line one"));

        fs::write(&path, b"newer file").unwrap();
        assert!(restore(&item).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"newer file", "restore never overwrites");

        fs::remove_file(&path).unwrap();
        restore(&item).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"line one\nline two");
        assert!(list().is_empty() && store::load_hashes("allowed.txt").contains(&sha256));
        assert!(!store::recent_events(10).iter().any(|e| e.text.contains("Firewall could not remove")));
        add_with_firewall(&f, true).unwrap();
        assert_eq!(list().remove(0).firewall_requested, Some(true));
        // An active scanner or a parallel test can hold a file in the folder for a moment.
        for attempt in 0..20 {
            match fs::remove_dir_all(&root) {
                Ok(()) => break,
                Err(e) if attempt == 19 => panic!("quarantine test cleanup failed: {e}"),
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(250)),
            }
        }
    }
}
