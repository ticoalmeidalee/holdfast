//! Signed app updates. A release is a manifest of file hashes signed with the maintainer's key, which lives only on
//! an offline drive. Installed copies trust nothing but the public key below: an update must verify against it, be a
//! newer version, and match every hash before it can replace the program.
use crate::{store, update, vault, win};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

/// The maintainer's public key. All zeros until the key is made, which turns app updates off.
pub const RELEASE_KEY: [u8; 32] = [0; 32];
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
    if RELEASE_KEY == [0; 32] {
        return Err("app updates are not set up in this build".into());
    }
    let manifest = update::download(&format!("{BASE}manifest.json"), "65536")?;
    let signature = update::download(&format!("{BASE}manifest.sig"), "256")?;
    let m = verify(&manifest, &signature, &RELEASE_KEY)?;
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
    if RELEASE_KEY == [0; 32] {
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
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    store::refuse_links(&dir).map_err(|e| e.to_string())?;
    for f in &m.files {
        let bytes = update::download(&format!("{BASE}{}", f.name), &f.size.to_string())?;
        if bytes.len() as u64 != f.size || store::hex(&Sha256::digest(&bytes)) != f.sha256.to_lowercase() {
            return Err(format!("the downloaded {} does not match the signed release, so nothing was changed", f.name));
        }
        store::write_atomic(&dir.join(&f.name), &bytes).map_err(|e| e.to_string())?;
    }
    win::hidden(dir.join("holdfast.exe")).args(["install", "--after", &after.to_string()]).spawn().map_err(|e| e.to_string())?;
    Ok(())
}

/// For `install --after <pid>`: waits up to a minute for that process to exit.
pub fn wait_for_exit(pid: u32) {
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

/// Signs the release in `dir` (holdfast.exe and, if present, holdfast_amsi.dll) as `version`, writing
/// manifest.json and manifest.sig beside them.
pub fn sign(key_path: &Path, dir: &Path, version_text: &str) -> Result<String, String> {
    version(version_text).ok_or("give the version as three numbers, such as 0.2.0")?;
    let exe = dir.join("holdfast.exe");
    // The program reports the version it was built as, so a release cannot be labelled as another one.
    let built = std::process::Command::new(&exe).arg("version").output().map_err(|e| format!("{}: {e}", exe.display()))?;
    let built = String::from_utf8_lossy(&built.stdout).trim().to_string();
    if built != version_text {
        return Err(format!("{} was built as version {built:?}, not {version_text}", exe.display()));
    }
    let mut files = Vec::new();
    for name in FILES {
        let Ok(bytes) = std::fs::read(dir.join(name)) else { continue };
        files.push(FileEntry { name: name.into(), sha256: store::hex(&Sha256::digest(&bytes)), size: bytes.len() as u64 });
    }
    let manifest = serde_json::to_vec_pretty(&Manifest { version: version_text.into(), files }).map_err(|e| e.to_string())?;
    let pass = vault::ask_passphrase("Release key passphrase: ")?;
    let seed = vault::open_small(KEY_MAGIC, pass.text()?, &std::fs::read(key_path).map_err(|e| e.to_string())?)?;
    let key = SigningKey::from_bytes(seed.0.as_slice().try_into().map_err(|_| "the key file holds the wrong size of key")?);
    if RELEASE_KEY != [0; 32] && key.verifying_key().as_bytes() != &RELEASE_KEY {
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
