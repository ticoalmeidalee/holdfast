use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn scan(root: &Path, name: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_holdfast"))
        .env("HOLDFAST_DATA", root.join("data"))
        .arg("scan")
        .arg(root.join(name))
        .output()
        .unwrap()
}

#[test]
fn incomplete_scans_never_return_clean_and_hits_still_take_priority() {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
    let root = std::env::temp_dir().join(format!("holdfast-cli-{}-{}", std::process::id(), now.as_nanos()));
    fs::create_dir(&root).unwrap();
    fs::write(root.join("plain.txt"), "ordinary text").unwrap();
    fs::write(root.join("broken.zip"), b"PK\x03\x04broken").unwrap();
    let damaged = scan(&root, "broken.zip");
    let missing = scan(&root, "plain.txt");
    fs::write(root.join("data/rules.bin"), b"invalid rules").unwrap();
    let corrupt = scan(&root, "plain.txt");
    assert!(Command::new(env!("CARGO_BIN_EXE_holdfast"))
        .env("HOLDFAST_DATA", root.join("data"))
        .arg("test-file")
        .arg(root.join("marker.txt"))
        .output()
        .unwrap()
        .status
        .success());
    let mixed = scan(&root, "");
    // Offline fixture for the normal path, independent of the user's installation.
    let mut compiler = yara_x::Compiler::new();
    let pack: String = (0..1000).map(|i| format!("rule Fixture{i} {{ condition: false }}\n")).collect();
    compiler.add_source(pack.as_str()).unwrap();
    fs::write(root.join("data/rules.bin"), compiler.build().serialize().unwrap()).unwrap();
    fs::create_dir(root.join("empty")).unwrap();
    let empty = scan(&root, "empty");
    let damaged_with_rules = scan(&root, "broken.zip");
    let clean = scan(&root, "plain.txt");
    let cached = scan(&root, "plain.txt");
    fs::remove_dir_all(&root).unwrap();

    assert_eq!(damaged.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&damaged.stdout).contains("damaged archive"));
    for result in [missing, corrupt] {
        assert_eq!(result.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&result.stderr).contains("holdfast update"));
    }
    assert_eq!(mixed.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&mixed.stdout).contains("THREAT"));
    assert!(String::from_utf8_lossy(&mixed.stderr).contains("Scan incomplete"));
    assert_eq!(empty.status.code(), Some(2));
    assert_eq!(damaged_with_rules.status.code(), Some(2));
    assert_eq!(clean.status.code(), Some(0));
    assert_eq!(cached.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&cached.stdout).contains("1 unchanged"));
}
