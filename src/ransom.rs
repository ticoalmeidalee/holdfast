//! Ransomware early warning. Decoy files are planted in watched folders; if one is rewritten the
//! guard knows encryption has started and acts before more files are lost.
use std::fs::File;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

/// Decoy names chosen because they look worth stealing. Content is harmless and never matches a rule.
const CANARIES: &[(&str, &str)] = &[
    ("passwords.txt", "Holdfast canary. Do not edit."),
    ("tax-return-2026.txt", "Holdfast canary. Do not edit."),
    ("client-contracts.txt", "Holdfast canary. Do not edit."),
];

/// Where decoys go below a watched `root`: the folders people keep files in, because ransomware goes for those.
/// `holds_profiles` is set for the service, whose root is the folder with every user's profile in it.
pub fn folders(root: &Path, holds_profiles: bool) -> Vec<PathBuf> {
    let mut homes = homes(root, holds_profiles);
    let named = |path: &Path, names: &[&str]| {
        path.file_name().is_some_and(|n| names.iter().any(|name| n.eq_ignore_ascii_case(name)))
    };
    // OneDrive moves Documents and Desktop into its own folder, called "OneDrive" or "OneDrive - Company".
    let is_onedrive = |p: &PathBuf| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("OneDrive"));
    let cloud: Vec<_> = homes.iter().flat_map(|h| subfolders(h)).filter(is_onedrive).collect();
    homes.extend(cloud);
    homes.iter().flat_map(|h| subfolders(h)).filter(|p| named(p, &["Documents", "Desktop", "Downloads"])).collect()
}

pub fn homes(root: &Path, holds_profiles: bool) -> Vec<PathBuf> {
    if !holds_profiles {
        return vec![root.into()];
    }
    subfolders(root).into_iter().filter(|p| {
        !["Public", "Default", "Default User", "All Users"].iter().any(|n| p.file_name().is_some_and(|f| f.eq_ignore_ascii_case(n)))
    }).collect()
}

/// Leaves out links, which could lead the service anywhere. A folder that cannot be read counts as empty.
fn subfolders(dir: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
    entries.filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect()
}

/// Writes the decoys into `root` if they are not already there. Returns the paths it manages, which
/// leaves out a file of the user's own that happens to have the same name.
pub fn plant(root: &Path) -> Vec<PathBuf> {
    let mut planted = Vec::new();
    for (name, body) in CANARIES {
        let path = root.join(name);
        // Fails when anything is there already, even a broken link, which a plain write would follow.
        let _ = File::create_new(&path).and_then(|mut f| f.write_all(body.as_bytes()));
        if is_tampered(&path).is_ok_and(|t| !t) {
            planted.push(path);
        }
    }
    planted
}

/// True when `path` is named like a decoy. Only the paths from `plant` are certain to be Holdfast's.
pub fn is_canary(path: &Path) -> bool {
    CANARIES.iter().any(|(name, _)| path.file_name().is_some_and(|n| n == *name))
}

/// True when `path` is a decoy exactly as Holdfast wrote it. Any other file with such a name may be the user's own.
pub fn is_untouched_canary(path: &Path) -> bool {
    is_canary(path) && is_tampered(path).is_ok_and(|tampered| !tampered)
}

/// True when a decoy no longer holds what Holdfast wrote, or was renamed away.
pub fn is_tampered(path: &Path) -> std::io::Result<bool> {
    match std::fs::read(path) {
        Ok(data) => Ok(!CANARIES.iter().any(|(name, body)| path.ends_with(name) && data == body.as_bytes())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canaries_are_planted_and_recognised() {
        let root = std::env::temp_dir().join(format!("holdfast-canary-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let planted = plant(&root);
        assert_eq!(planted.len(), CANARIES.len());
        assert!(planted.iter().all(|p| p.exists()));
        assert!(is_canary(&planted[0]));
        assert!(!is_canary(&root.join("real-document.txt")));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn decoys_go_into_the_document_folders_of_real_profiles() {
        let users = std::env::temp_dir().join(format!("holdfast-profiles-{}", std::process::id()));
        // One folder is lower case: the guard compares paths exactly, so the name on disk has to be kept.
        let wanted = [r"ann\Desktop", r"ann\Documents", r"ann\OneDrive - Work\Documents", r"bob\downloads"].map(|f| users.join(f));
        let others = [r"ann\Music", r"Public\Documents", r"Default\Documents", r"Default User\Documents", "empty", "outside"];
        for dir in wanted.iter().cloned().chain(others.map(|f| users.join(f))) {
            std::fs::create_dir_all(dir).unwrap();
        }
        std::fs::write(users.join("desktop.ini"), "").unwrap();
        // The service must not be led out of a profile by a link.
        for link in [r"bob\Documents", "All Users"] {
            let mut mklink = crate::win::hidden(crate::win::system32("cmd.exe"));
            mklink.args(["/c", "mklink", "/J"]).arg(users.join(link)).arg(users.join("outside"));
            assert!(mklink.output().unwrap().status.success());
        }

        let sorted = |mut v: Vec<PathBuf>| {
            v.sort();
            v
        };
        assert_eq!(sorted(folders(&users, true)), wanted);
        assert_eq!(sorted(folders(&users.join("ann"), false)), wanted[..3]);
        assert!(folders(&users.join("missing"), true).is_empty());
        std::fs::remove_dir_all(&users).unwrap();
    }

    #[test]
    fn only_a_changed_decoy_counts_as_tampered() {
        let root = std::env::temp_dir().join(format!("holdfast-tamper-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let own = root.join("passwords.txt");
        std::fs::write(&own, "the user's own file").unwrap();
        let planted = plant(&root);
        assert!(!planted.contains(&own));
        assert_eq!(std::fs::read(&own).unwrap(), b"the user's own file");
        assert!(!is_tampered(&planted[0]).unwrap());
        assert!(is_untouched_canary(&planted[0]));
        assert!(is_canary(&own) && !is_untouched_canary(&own), "the name alone does not make it a decoy");
        std::fs::write(&planted[0], [0x9f; 64]).unwrap();
        assert!(is_tampered(&planted[0]).unwrap());
        assert!(!is_tampered(&planted[1]).unwrap());
        std::fs::rename(&planted[1], root.join("client-contracts.txt.locked")).unwrap();
        assert!(is_tampered(&planted[1]).unwrap());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
