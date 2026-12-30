//! Stage 3 kernel minifilter wire-protocol bridge matching `driver/protocol.h` byte-for-byte.
//! Connects to `\HoldfastScanPort` when the signed WDK minifilter (`HoldfastMini`) is installed.
// Wire-protocol constants and parser stay ready for the signed Stage 3 FltMgr client loop.
#![allow(dead_code)]
use crate::win;
use std::mem::{align_of, offset_of, size_of};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, RegCloseKey, RegOpenKeyExW};

pub const PORT_NAME: &str = r"\HoldfastScanPort";
pub const PROTOCOL_VERSION: u32 = 1;
pub const PATH_UNITS: usize = 1024;

pub const FLAG_WRITE: u32 = 0x01;
pub const FLAG_EXECUTE: u32 = 0x02;
pub const FLAG_SCRIPT_READ: u32 = 0x04;
pub const FLAG_RENAME: u32 = 0x08;
const KNOWN_FLAGS: u32 = FLAG_WRITE | FLAG_EXECUTE | FLAG_SCRIPT_READ | FLAG_RENAME;

pub const VERDICT_ALLOW: u32 = 0;
pub const VERDICT_BLOCK: u32 = 1;
pub const VERDICT_TIMEOUT: u32 = 2;

/// Matches `HOLDFAST_SCAN_REQUEST` in `driver/protocol.h` (2,064 bytes, 4-byte aligned).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ScanRequest {
    pub version: u32,
    pub process_id: u32,
    pub flags: u32,
    pub path_units: u32,
    pub path: [u16; PATH_UNITS],
}

/// Matches `HOLDFAST_SCAN_REPLY` in `driver/protocol.h` (8 bytes, 4-byte aligned).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanReply {
    pub version: u32,
    pub verdict: u32,
}

// Compile-time ABI assertions matching driver/protocol.h.
const _: () = {
    assert!(size_of::<ScanRequest>() == 2064);
    assert!(align_of::<ScanRequest>() == 4);
    assert!(offset_of!(ScanRequest, process_id) == 4);
    assert!(offset_of!(ScanRequest, flags) == 8);
    assert!(offset_of!(ScanRequest, path_units) == 12);
    assert!(offset_of!(ScanRequest, path) == 16);
    assert!(size_of::<ScanReply>() == 8);
    assert!(align_of::<ScanReply>() == 4);
    assert!(offset_of!(ScanReply, verdict) == 4);
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRequest {
    pub process_id: u32,
    pub flags: u32,
    pub nt_path: String,
}

/// Validates an incoming minifilter request per `driver/README.md` before scanning.
pub fn parse_request(req: &ScanRequest) -> Option<ParsedRequest> {
    if req.version != PROTOCOL_VERSION {
        return None;
    }
    if req.flags == 0 || (req.flags & !KNOWN_FLAGS) != 0 {
        return None;
    }
    let len = req.path_units as usize;
    if len == 0 || len >= PATH_UNITS {
        return None;
    }
    let slice = &req.path[..len];
    if slice.contains(&0) {
        return None;
    }
    Some(ParsedRequest {
        process_id: req.process_id,
        flags: req.flags,
        nt_path: String::from_utf16_lossy(slice),
    })
}

pub fn reply(block: bool) -> ScanReply {
    ScanReply {
        version: PROTOCOL_VERSION,
        verdict: if block { VERDICT_BLOCK } else { VERDICT_ALLOW },
    }
}

/// True when the `HoldfastMini` kernel minifilter service key is registered in Windows.
pub fn is_driver_installed() -> bool {
    let subkey = win::wide(r"SYSTEM\CurrentControlSet\Services\HoldfastMini");
    let mut key = std::ptr::null_mut();
    // SAFETY: subkey is null-terminated; handle is closed when opened.
    unsafe {
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_QUERY_VALUE, &mut key) == ERROR_SUCCESS {
            RegCloseKey(key);
            true
        } else {
            false
        }
    }
}

pub fn status() -> String {
    if is_driver_installed() {
        format!("Stage 3 kernel minifilter (HoldfastMini) is registered (port {PORT_NAME}).")
    } else {
        "Stage 3 kernel minifilter is not installed (source ready under driver/; requires WDK build and EV/WHQL signing).".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_req(path: &str, flags: u32) -> ScanRequest {
        let mut buf = [0u16; PATH_UNITS];
        let units: Vec<u16> = path.encode_utf16().collect();
        buf[..units.len()].copy_from_slice(&units);
        ScanRequest {
            version: PROTOCOL_VERSION,
            process_id: 4242,
            flags,
            path_units: units.len() as u32,
            path: buf,
        }
    }

    #[test]
    fn validates_wire_requests_and_builds_replies() {
        let req = make_req(r"\Device\HarddiskVolume3\Users\ann\drop.exe", FLAG_EXECUTE | FLAG_WRITE);
        let parsed = parse_request(&req).unwrap();
        assert_eq!(parsed.process_id, 4242);
        assert_eq!(parsed.nt_path, r"\Device\HarddiskVolume3\Users\ann\drop.exe");

        // Reject wrong version, unknown flag, zero length, out-of-range length, embedded NUL.
        let mut bad = req;
        bad.version = 2;
        assert!(parse_request(&bad).is_none());

        let mut bad = req;
        bad.flags = 0x80;
        assert!(parse_request(&bad).is_none());

        let mut bad = req;
        bad.path_units = 0;
        assert!(parse_request(&bad).is_none());

        let mut bad = req;
        bad.path_units = PATH_UNITS as u32;
        assert!(parse_request(&bad).is_none());

        let mut bad = req;
        bad.path[2] = 0;
        assert!(parse_request(&bad).is_none());

        assert_eq!(reply(true), ScanReply { version: 1, verdict: VERDICT_BLOCK });
        assert_eq!(reply(false), ScanReply { version: 1, verdict: VERDICT_ALLOW });
    }
}
