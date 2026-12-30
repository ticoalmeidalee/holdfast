use holdfast_core::hf_check;
use std::ffi::{CStr, CString};
use std::fs;
use std::io::Write;
use std::path::Path;

const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn check(mode: i32, input: &str, hashes: &str, domains: &str) -> (i32, String) {
    let [i, h, d] = [input, hashes, domains].map(|s| CString::new(s).unwrap());
    let mut out = [0i8; 1024];
    // SAFETY: the input strings and output buffer remain live across the call.
    unsafe {
        let code = hf_check(
            mode,
            i.as_ptr(),
            h.as_ptr(),
            d.as_ptr(),
            out.as_mut_ptr(),
            out.len(),
        );
        assert_eq!(out[1023], 0);
        (code, CStr::from_ptr(out.as_ptr()).to_str().unwrap().into())
    }
}

fn zip(bytes: &[u8]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    z.start_file("test.txt", zip::write::SimpleFileOptions::default())
        .unwrap();
    z.write_all(bytes).unwrap();
    z.finish().unwrap().into_inner()
}

fn file(root: &Path, name: &str, data: &[u8]) -> String {
    let path = root.join(name);
    fs::write(&path, data).unwrap();
    path.to_str().unwrap().into()
}

#[test]
fn native_file_and_archive_results_are_bounded_and_read_only() {
    let root = std::env::temp_dir().join(format!("hf-core-files-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let hashes = file(
        &root,
        "hashes.csv",
        format!("name,sha256\nfile,{ABC}\n").as_bytes(),
    );
    let domains = file(&root, "domains", b"bad.invalid\n");
    let run = |data: &[u8]| check(0, &file(&root, "test.bin", data), &hashes, &domains).0;
    assert_eq!(run(b"abc"), 1);
    assert_eq!(fs::read(root.join("test.bin")).unwrap(), b"abc");
    assert_eq!(run(b"abcd"), 0);
    assert_eq!(run(b"read https://sub.bad.invalid/path"), 1);
    assert_eq!(run(&zip(&zip(b"abc"))), 1);
    assert_eq!(run(b"PK\x03\x04oops"), 2);
    assert_eq!(run(&zip(&zip(&zip(&zip(b"ordinary"))))), 2);
    let huge = root.join("large");
    fs::File::create_new(&huge)
        .unwrap()
        .set_len(32 * 1024 * 1024 + 1)
        .unwrap();
    assert_eq!(check(0, huge.to_str().unwrap(), &hashes, &domains).0, 2);
    let sample = file(&root, "sample.txt", b"ordinary");
    assert_eq!(check(0, &sample, "", "").0, 2);
    assert_eq!(check(0, &sample, "", &domains).0, 2);
    assert_eq!(check(0, &sample, &hashes, "unreadable").0, 2);
    let marker = ["HOLDFAST", "HARMLESS", "TEST"].join("-");
    assert_eq!(
        check(0, &file(&root, "marker", marker.as_bytes()), "", "").0,
        1
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn link_checks_and_list_imports_do_not_claim_missing_coverage() {
    let root = std::env::temp_dir().join(format!("hf-core-lists-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let hashes = file(&root, "hashes", ABC.as_bytes());
    let domains = file(&root, "domains", b"# test\nbad.invalid\nBAD.invalid\n");
    let invalid = file(&root, "invalid", b"not a list");
    assert_eq!(check(1, "bad.invalid", "", "").0, 2);
    assert_eq!(check(1, "notbad.invalid", "", &domains).0, 0);
    assert_eq!(check(1, "a.BAD.invalid.", "", &domains).0, 1);
    assert_eq!(check(1, "bad.invalid/extra", "", &domains).0, 2);
    assert_eq!(check(2, &hashes, "", "").0, 0);
    assert_eq!(check(3, &domains, "", "").0, 0);
    for mode in [2, 3] {
        assert_eq!(check(mode, &invalid, "", "").0, 2);
    }
    assert_eq!(check(4, "", "", "").0, 2);
    assert_eq!(
        check(4, "", &hashes, &domains),
        (0, "1 hash · 1 domain".into())
    );
    assert_eq!(check(99, "", "", "").0, 2);
    fs::remove_dir_all(root).unwrap();
}
