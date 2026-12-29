//! Ransomware early warning. Decoy files are planted in watched folders; if one is rewritten the
//! guard knows encryption has started and acts before more files are lost.
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Decoy names chosen because they look worth stealing. Content is harmless and never matches a rule.
const CANARIES: &[(&str, &str)] = &[
    ("passwords.txt", "Holdfast canary. Do not edit."),
    ("tax-return-2026.txt", "Holdfast canary. Do not edit."),
    ("client-contracts.txt", "Holdfast canary. Do not edit."),
];

/// Writes the decoys into `root` if they are not already there. Returns the paths it manages, which
/// leaves out a file of the user's own that happens to have the same name.
pub fn plant(root: &Path) -> Vec<PathBuf> {
    let mut planted = Vec::new();
    for (name, body) in CANARIES {
        let path = root.join(name);
        if !path.exists() {
            let _ = std::fs::write(&path, body);
        }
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
    fn only_a_changed_decoy_counts_as_tampered() {
        let root = std::env::temp_dir().join(format!("holdfast-tamper-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let own = root.join("passwords.txt");
        std::fs::write(&own, "the user's own file").unwrap();
        let planted = plant(&root);
        assert!(!planted.contains(&own));
        assert_eq!(std::fs::read(&own).unwrap(), b"the user's own file");
        assert!(!is_tampered(&planted[0]).unwrap());
        std::fs::write(&planted[0], [0x9f; 64]).unwrap();
        assert!(is_tampered(&planted[0]).unwrap());
        assert!(!is_tampered(&planted[1]).unwrap());
        std::fs::rename(&planted[1], root.join("client-contracts.txt.locked")).unwrap();
        assert!(is_tampered(&planted[1]).unwrap());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
