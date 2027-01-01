//! Signed app updates. A release is a manifest of file hashes signed with the maintainer's key, which lives only on
//! an offline drive. Installed copies trust nothing but the public key below: an update must verify against it, be a
//! newer version, and match every hash before it can replace the program.
use crate::{guard, store, update, vault, win};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

/// The maintainer's public key, made 2026-12-31. All zeros would turn app updates off.
static RELEASE_KEY: [u8; 32] = [
    0x86, 0x8a, 0x34, 0xbf, 0x83, 0x93, 0x36, 0x17, 0xd7, 0x10, 0x7a, 0x30, 0x98, 0xf2, 0x8d, 0xb3,
    0x30, 0xd9, 0xa3, 0x86, 0x19, 0x7d, 0xe7, 0x16, 0xa2, 0x58, 0x5c, 0xd3, 0xd0, 0xbd, 0x1e, 0xaf,
];
/// Also found in the program's bytes, so that signing can check a build without running it.
const BUILT_AS: &str = concat!("HOLDFAST-VERSION:", env!("CARGO_PKG_VERSION"), ";");
const BASE: &str = "https://github.com/ticoalmeidalee/holdfast/releases/latest/download/";
const KEY_MAGIC: &[u8; 8] = b"HFRELKEY";
/// The only files a release may carry, so a manifest can never name a path of its own.
const FILES: [&str; 2] = ["holdfast.exe", "holdfast_amsi.dll"];
const MAX_FILE: u64 = 256 << 20;
const MIN_PASSPHRASE: usize = 12;

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct Manifest {
    pub version: String,
    pub files: Vec<FileEntry>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct FileEntry {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

/// The trusted key. `black_box` keeps its bytes together in the program, where `check_build` looks for them.
fn release_key() -> &'static [u8; 32] {
    std::hint::black_box(&RELEASE_KEY)
}

pub fn built_as() -> &'static str {
    std::hint::black_box(BUILT_AS).trim_start_matches("HOLDFAST-VERSION:").trim_end_matches(';')
}

/// "1.2.3" as numbers. Anything else is not a version Holdfast publishes.
fn version(text: &str) -> Option<(u64, u64, u64)> {
    let mut parts = text.split('.').map(|p| p.parse::<u64>().ok());
    match (parts.next()?, parts.next()?, parts.next()?, parts.next()) {
        (Some(a), Some(b), Some(c), None) => Some((a, b, c)),
        _ => None,
    }
}

fn is_newer(candidate: &str, current: &str) -> bool {
    matches!((version(candidate), version(current)), (Some(a), Some(b)) if a > b)
}

/// The manifest, if `signature` is the trusted key's signature over exactly these bytes and every file is allowed.
fn verify(manifest: &[u8], signature: &[u8], key: &[u8; 32]) -> Result<Manifest, String> {
    let key = VerifyingKey::from_bytes(key).map_err(|_| "the release key is not valid")?;
    let signature = Signature::from_slice(signature).map_err(|_| "the release signature is malformed")?;
    key.verify_strict(manifest, &signature).map_err(|_| "the release is not signed by the Holdfast maintainer")?;
    let m: Manifest = serde_json::from_slice(manifest).map_err(|e| format!("the release manifest is not readable: {e}"))?;
    version(&m.version).ok_or("the release version is not readable")?;
    let mut names: Vec<&str> = m.files.iter().map(|f| f.name.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    if names.len() != m.files.len() || !names.iter().all(|n| FILES.contains(n)) || !names.contains(&"holdfast.exe") {
        return Err("the release lists files Holdfast does not install".into());
    }
    if m.files.iter().any(|f| f.size > MAX_FILE || f.sha256.len() != 64) {
        return Err("the release lists a file that is too large or has no proper hash".into());
    }
    Ok(m)
}

/// A newer signed release, if there is one. An error when it cannot be checked, never a silent "up to date".
pub fn check() -> Result<Option<Manifest>, String> {
    if release_key() == &[0; 32] {
        return Err("app updates are not set up in this build".into());
    }
    let manifest = update::download(&format!("{BASE}manifest.json"), "65536", "120")?;
    let signature = update::download(&format!("{BASE}manifest.sig"), "256", "120")?;
    let m = verify(&manifest, &signature, release_key())?;
    Ok(is_newer(&m.version, env!("CARGO_PKG_VERSION")).then_some(m))
}

fn found_path() -> std::path::PathBuf {
    store::data_dir().join("release-available")
}

/// The newer version the daily check found, if this copy is still older than it.
pub fn found() -> Option<String> {
    let v = std::fs::read_to_string(found_path()).ok()?.trim().to_string();
    is_newer(&v, env!("CARGO_PKG_VERSION")).then_some(v)
}

/// For the guard's daily check: notes a newer release and tells the user once per version.
pub fn daily_check() {
    if release_key() == &[0; 32] {
        return;
    }
    match check() {
        Ok(Some(m)) if found().as_deref() != Some(m.version.as_str()) => {
            let _ = store::write_atomic(&found_path(), m.version.as_bytes());
            store::log_event("info", format!("Holdfast {} is available", m.version));
            crate::notifications::notify(crate::notifications::Alert::UpdateAvailable);
        }
        Ok(_) => {}
        Err(e) => store::log_event("info", format!("Could not check for a Holdfast update: {e}")),
    }
}

/// Downloads and checks every file of `m`, then hands over to the new copy, which installs itself once process
/// `after` (the caller) has exited: Windows will not replace a program that is running.
pub fn install(m: &Manifest, after: u32) -> Result<(), String> {
    let dir = store::data_dir().join("update");
    // Half an hour, so that a slow connection can finish.
    fetch(m, &dir, |f| update::download(&format!("{BASE}{}", f.name), &f.size.to_string(), "1800"))?;
    win::hidden(dir.join("holdfast.exe")).args(["install", "--after", &after.to_string()]).spawn().map_err(|e| e.to_string())?;
    Ok(())
}

/// Fills `dir` with the files of `m` and nothing else: the new copy installs whatever AMSI provider lies beside it.
fn fetch(m: &Manifest, dir: &Path, get: impl Fn(&FileEntry) -> Result<Vec<u8>, String>) -> Result<(), String> {
    store::refuse_links(dir).map_err(|e| e.to_string())?;
    match std::fs::remove_dir_all(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("the last update's files could not be cleared: {e}")),
        _ => {}
    }
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    for f in &m.files {
        let bytes = get(f)?;
        if bytes.len() as u64 != f.size || store::hex(&Sha256::digest(&bytes)) != f.sha256.to_lowercase() {
            return Err(format!("the downloaded {} does not match the signed release, so nothing was changed", f.name));
        }
        store::write_atomic(&dir.join(&f.name), &bytes).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// `install --after <pid>`: the new copy's side of an update. Nobody sees its output, so a failure goes to Activity,
/// and the app reopens either way: the new one, or the old one that is still in place.
pub fn take_over(pid: u32) -> Result<(), String> {
    wait_for_exit(pid);
    let done = guard::turn_on();
    if let Err(e) = &done {
        store::log_event("warning", format!("The Holdfast update did not finish: {e}. Close every Holdfast window and try again."));
    }
    let _ = std::process::Command::new(store::data_dir().join("Holdfast.exe")).spawn();
    done
}

/// Waits up to a minute for that process to exit.
fn wait_for_exit(pid: u32) {
    let start = std::time::Instant::now();
    while win::Process::open(pid).is_some() && start.elapsed() < std::time::Duration::from_secs(60) {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
}

/// Makes the signing key at `path` (on the offline drive), sealed under a passphrase typed twice. Prints the
/// public key, which goes into `RELEASE_KEY`. Never overwrites a key: losing one ends updates for every copy.
pub fn new_key(path: &Path) -> Result<String, String> {
    if path.exists() {
        return Err(format!("{} already exists. Holdfast never replaces a signing key", path.display()));
    }
    let pass = vault::ask_passphrase("Passphrase for the new release key: ")?;
    if pass.0.len() < MIN_PASSPHRASE {
        return Err(format!("use at least {MIN_PASSPHRASE} characters"));
    }
    if vault::ask_passphrase("Type it again: ")?.0 != pass.0 {
        return Err("the two passphrases differ".into());
    }
    let seed = vault::random_key()?;
    let seed: &[u8; 32] = seed.0.as_slice().try_into().map_err(|_| "key size")?;
    let file = vault::seal_small(KEY_MAGIC, pass.text()?, seed)?;
    // Written once, never renamed over anything.
    let mut out = std::fs::File::create_new(path).map_err(|e| e.to_string())?;
    std::io::Write::write_all(&mut out, &file).and_then(|()| out.sync_all()).map_err(|e| e.to_string())?;
    drop(out);
    // Read back, so a bad drive shows up now and not at the first release.
    let back = vault::open_small(KEY_MAGIC, pass.text()?, &std::fs::read(path).map_err(|e| e.to_string())?)?;
    if back.0 != seed {
        return Err("the key file did not read back correctly. Do not use this drive".into());
    }
    Ok(store::hex(SigningKey::from_bytes(seed).verifying_key().as_bytes()))
}

/// Fails unless the program was built as `version` and trusts `key`. Reads its bytes and never runs it: the signing key
/// is within reach at that moment, and a build that turned out to be hostile could take it.
fn check_build(exe: &[u8], version: &str, key: &[u8; 32]) -> Result<(), String> {
    let holds = |needle: &[u8]| exe.windows(needle.len()).any(|w| w == needle);
    if key == &[0; 32] {
        return Err("RELEASE_KEY is not set in this program, so it cannot sign releases".into());
    }
    if !holds(format!("HOLDFAST-VERSION:{version};").as_bytes()) {
        return Err(format!("holdfast.exe was not built as version {version}"));
    }
    if !holds(key) {
        return Err("holdfast.exe does not trust this release key, so it could never update itself".into());
    }
    Ok(())
}

/// Signs the release in `dir` (holdfast.exe and, if present, holdfast_amsi.dll) as `version`, writing
/// manifest.json and manifest.sig beside them.
pub fn sign(key_path: &Path, dir: &Path, version_text: &str) -> Result<String, String> {
    version(version_text).ok_or("give the version as three numbers, such as 0.2.0")?;
    let mut files = Vec::new();
    for name in FILES {
        let bytes = match std::fs::read(dir.join(name)) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && name != "holdfast.exe" => continue,
            Err(e) => return Err(format!("{name} could not be read, so nothing was signed: {e}")),
        };
        if name == "holdfast.exe" {
            check_build(&bytes, version_text, release_key())?;
        }
        files.push(FileEntry { name: name.into(), sha256: store::hex(&Sha256::digest(&bytes)), size: bytes.len() as u64 });
    }
    let manifest = serde_json::to_vec_pretty(&Manifest { version: version_text.into(), files }).map_err(|e| e.to_string())?;
    let pass = vault::ask_passphrase("Release key passphrase: ")?;
    let seed = vault::open_small(KEY_MAGIC, pass.text()?, &std::fs::read(key_path).map_err(|e| e.to_string())?)?;
    let key = SigningKey::from_bytes(seed.0.as_slice().try_into().map_err(|_| "the key file holds the wrong size of key")?);
    if key.verifying_key().as_bytes() != release_key() {
        return Err("this is not the key installed copies trust, so they would refuse the release".into());
    }
    let signature = key.sign(&manifest);
    verify(&manifest, &signature.to_bytes(), key.verifying_key().as_bytes())?;
    store::write_atomic(&dir.join("manifest.json"), &manifest).map_err(|e| e.to_string())?;
    store::write_atomic(&dir.join("manifest.sig"), &signature.to_bytes()).map_err(|e| e.to_string())?;
    Ok(format!("Signed {version_text}. Upload holdfast.exe, holdfast_amsi.dll, manifest.json and manifest.sig to a GitHub release."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed(key: &SigningKey, m: &Manifest) -> (Vec<u8>, Vec<u8>) {
        let bytes = serde_json::to_vec(m).unwrap();
        let sig = key.sign(&bytes).to_bytes().to_vec();
        (bytes, sig)
    }

    fn release(names: &[&str]) -> Manifest {
        let files = names.iter().map(|n| FileEntry { name: n.to_string(), sha256: "a".repeat(64), size: 10 }).collect();
        Manifest { version: "0.2.0".into(), files }
    }

    #[test]
    fn only_the_trusted_key_and_untouched_manifests_verify() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let trusted = *key.verifying_key().as_bytes();
        let (bytes, sig) = signed(&key, &release(&["holdfast.exe", "holdfast_amsi.dll"]));
        assert_eq!(verify(&bytes, &sig, &trusted).unwrap().files.len(), 2);

        let other = *SigningKey::from_bytes(&[8; 32]).verifying_key().as_bytes();
        assert!(verify(&bytes, &sig, &other).is_err(), "another key");
        let mut altered = bytes.clone();
        let at = altered.iter().position(|&b| b == b'2').unwrap();
        altered[at] = b'9';
        assert!(verify(&altered, &sig, &trusted).is_err(), "a changed byte");
        assert!(verify(&bytes, &sig[..63], &trusted).is_err(), "a cut signature");
    }

    #[test]
    fn a_signed_manifest_still_cannot_name_other_files() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let trusted = *key.verifying_key().as_bytes();
        for names in [&[r"..\evil.exe"][..], &["holdfast_amsi.dll"], &["holdfast.exe", "holdfast.exe"], &["holdfast.exe", "run.bat"]] {
            let (bytes, sig) = signed(&key, &release(names));
            assert!(verify(&bytes, &sig, &trusted).is_err(), "{names:?}");
        }
        let mut big = release(&["holdfast.exe"]);
        big.files[0].size = MAX_FILE + 1;
        let (bytes, sig) = signed(&key, &big);
        assert!(verify(&bytes, &sig, &trusted).is_err(), "too large");
    }

    #[test]
    fn only_a_higher_version_is_an_update() {
        assert!(is_newer("0.2.0", "0.1.0") && is_newer("1.0.0", "0.9.9") && is_newer("0.1.10", "0.1.9"));
        assert!(!is_newer("0.1.0", "0.1.0"), "same");
        assert!(!is_newer("0.0.9", "0.1.0"), "downgrade");
        assert!(!is_newer("0.2", "0.1.0") && !is_newer("0.2.0-beta", "0.1.0") && !is_newer("v0.2.0", "0.1.0"));
    }

    #[test]
    fn an_update_keeps_only_files_that_match_the_signed_release() {
        let dir = std::env::temp_dir().join(format!("hf-release-fetch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("holdfast_amsi.dll"), "left over").unwrap();
        let mut m = release(&["holdfast.exe"]);
        m.files[0].size = 4;
        m.files[0].sha256 = store::hex(&Sha256::digest(b"good"));
        for bad in [&b"evil"[..], b"goo", b"good!"] {
            assert!(fetch(&m, &dir, |_| Ok(bad.to_vec())).unwrap_err().contains("does not match"));
            assert!(!dir.join("holdfast.exe").exists());
        }
        fetch(&m, &dir, |_| Ok(b"good".to_vec())).unwrap();
        assert_eq!(std::fs::read(dir.join("holdfast.exe")).unwrap(), b"good");
        assert!(!dir.join("holdfast_amsi.dll").exists(), "a file the release does not list");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_a_build_of_that_version_with_the_same_key_is_signed() {
        let key = [7; 32];
        let build = [b"..HOLDFAST-VERSION:0.2.0;..".as_slice(), &key, b".."].concat();
        check_build(&build, "0.2.0", &key).unwrap();
        assert!(check_build(&build, "0.2", &key).is_err() && check_build(&build, "0.2.1", &key).is_err(), "another version");
        assert!(check_build(&build, "0.2.0", &[8; 32]).is_err(), "another key");
        assert!(check_build(&[build, vec![0; 64]].concat(), "0.2.0", &[0; 32]).is_err(), "no key");
        // What check_build looks for really is in a compiled program.
        let me = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(built_as(), env!("CARGO_PKG_VERSION"));
        assert!(me.windows(BUILT_AS.len()).any(|w| w == BUILT_AS.as_bytes()));
    }

    #[test]
    fn a_failed_update_keeps_the_old_copy_and_says_so_in_activity() {
        const CHILD: &str = "HOLDFAST_TAKE_OVER_TEST";
        // The data folder comes from the environment, which all tests share, so this one runs again as its own process.
        let Some(root) = std::env::var_os(CHILD).map(std::path::PathBuf::from) else {
            let root = std::env::temp_dir().join(format!("hf-take-over-{}", std::process::id()));
            std::fs::create_dir_all(&root).unwrap();
            let done = win::hidden(std::env::current_exe().unwrap())
                .args(["--exact", "release::tests::a_failed_update_keeps_the_old_copy_and_says_so_in_activity"])
                .env(CHILD, &root).env("HOLDFAST_DATA", root.join("data"))
                .output().unwrap();
            let _ = std::fs::remove_dir_all(&root);
            assert!(done.status.success(), "{}{}", String::from_utf8_lossy(&done.stdout), String::from_utf8_lossy(&done.stderr));
            return;
        };
        assert!(store::data_dir().starts_with(&root));
        // Stands in for an open Holdfast window: a running program, which Windows will not replace.
        let installed = store::data_dir().join("Holdfast.exe");
        std::fs::copy(win::system32("ping.exe"), &installed).unwrap();
        let old = std::fs::read(&installed).unwrap();
        let mut open = win::hidden(&installed).args(["-n", "60", "127.0.0.1"]).stdout(std::process::Stdio::null()).spawn().unwrap();
        let result = take_over(0);
        open.kill().unwrap();
        open.wait().unwrap();
        assert!(result.is_err());
        assert_eq!(std::fs::read(&installed).unwrap(), old);
        assert!(store::recent_events(10).iter().any(|e| e.text.contains("update did not finish")));
    }

    #[test]
    fn the_key_file_opens_only_with_its_passphrase() {
        let file = vault::seal_small(KEY_MAGIC, "correct horse battery", &[9; 32]).unwrap();
        assert_eq!(vault::open_small(KEY_MAGIC, "correct horse battery", &file).unwrap().0, [9; 32]);
        assert!(vault::open_small(KEY_MAGIC, "wrong horse battery", &file).is_err());
        assert!(vault::open_small(b"HFVAULT2", "correct horse battery", &file).is_err(), "another kind of file");
        let mut damaged = file.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(vault::open_small(KEY_MAGIC, "correct horse battery", &damaged).is_err());
    }
}
