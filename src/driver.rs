//! Stage 3 kernel minifilter wire-protocol bridge matching `driver/protocol.h` byte-for-byte.
//! Connects to `\HoldfastScanPort` when the signed WDK minifilter (`HoldfastMini`) is installed.
//! The kernel waits 75 ms for a verdict, so answers come from memory only, and every doubt means allow.
use crate::{quarantine, win};
use std::collections::BTreeSet;
use std::ffi::c_void;
use std::mem::{align_of, offset_of, size_of};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_IO_PENDING, ERROR_SUCCESS, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, RegCloseKey, RegOpenKeyExW};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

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
#[allow(dead_code)] // Part of the protocol. The driver treats it as allow, so Holdfast never sends it.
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

/// `FILTER_MESSAGE_HEADER` from the Windows SDK (`fltUserStructures.h`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FilterMessageHeader {
    /// Zero when the kernel does not want a reply.
    pub reply_length: u32,
    pub message_id: u64,
}

/// `FILTER_REPLY_HEADER` from the Windows SDK (`fltUserStructures.h`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FilterReplyHeader {
    pub status: i32,
    pub message_id: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MessageBuffer {
    pub header: FilterMessageHeader,
    pub request: ScanRequest,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ReplyBuffer {
    pub header: FilterReplyHeader,
    pub reply: ScanReply,
}

// Compile-time ABI assertions matching driver/protocol.h and fltUserStructures.h.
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
    assert!(size_of::<FilterMessageHeader>() == 16);
    assert!(offset_of!(FilterMessageHeader, message_id) == 8);
    assert!(size_of::<MessageBuffer>() == 2080);
    assert!(offset_of!(MessageBuffer, request) == 16);
    assert!(size_of::<FilterReplyHeader>() == 16);
    assert!(offset_of!(FilterReplyHeader, message_id) == 8);
    assert!(size_of::<ReplyBuffer>() == 24);
    assert!(offset_of!(ReplyBuffer, reply) == 16);
    assert!(size_of::<Overlapped>() == 32);
    assert!(offset_of!(Overlapped, event) == 24);
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRequest {
    #[allow(dead_code)] // No policy looks at the program yet.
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

/// Turns `\Device\HarddiskVolume3\a.exe` into `C:\a.exe`, given pairs such as (`\Device\HarddiskVolume3`, `C:`).
pub fn map_nt_path(nt_path: &str, volumes: &[(String, String)]) -> Option<String> {
    volumes.iter().find_map(|(device, drive)| {
        let rest = nt_path.get(device.len()..)?;
        // The backslash keeps HarddiskVolume1 from matching HarddiskVolume10.
        (nt_path[..device.len()].eq_ignore_ascii_case(device) && rest.starts_with('\\')).then(|| format!("{drive}{rest}"))
    })
}

fn volumes() -> Vec<(String, String)> {
    ('A'..='Z')
        .filter_map(|letter| {
            let drive = format!("{letter}:");
            let mut buf = [0u16; 1024];
            // SAFETY: the name ends in zero, and the size given is the buffer's own.
            let len = unsafe { QueryDosDeviceW(win::wide(&drive).as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
            // Windows lists the current target first and older ones after a zero.
            let device = String::from_utf16_lossy(buf[..len as usize].split(|&u| u == 0).next()?);
            device.starts_with(r"\Device\").then_some((device, drive))
        })
        .collect()
}

/// Asks Windows again every few seconds, because drives come and go. That reads kernel memory, never a disk.
pub fn nt_to_dos_path(nt_path: &str) -> Option<String> {
    type Cached = Option<(Instant, Vec<(String, String)>)>;
    static CACHE: Mutex<Cached> = Mutex::new(None);
    let mut cache = CACHE.lock().unwrap();
    if cache.as_ref().is_none_or(|(read, _)| read.elapsed() > Duration::from_secs(5)) {
        *cache = Some((Instant::now(), volumes()));
    }
    map_nt_path(nt_path, &cache.as_ref()?.1)
}

/// Decides one request. `is_blocked` gets the drive-letter path, or the kernel's own when no drive matches, and must
/// answer from memory: reading a file here could wait on the very operation the kernel is holding.
pub fn evaluate_request(req: &ScanRequest, is_blocked: impl Fn(&str) -> bool) -> ScanReply {
    let Some(request) = parse_request(req) else { return reply(false) };
    // Only running is denied. Denying writes would also stop quarantine from putting a file back.
    if request.flags & (FLAG_EXECUTE | FLAG_SCRIPT_READ) == 0 {
        return reply(false);
    }
    reply(is_blocked(&nt_to_dos_path(&request.nt_path).unwrap_or(request.nt_path)))
}

/// Nothing when the kernel does not wait for an answer.
fn answer(message: &MessageBuffer, is_blocked: impl Fn(&str) -> bool) -> Option<ReplyBuffer> {
    (message.header.reply_length != 0).then(|| ReplyBuffer {
        header: FilterReplyHeader { status: 0, message_id: message.header.message_id },
        reply: evaluate_request(&message.request, is_blocked),
    })
}

// Declared here because windows-sys has these behind features that nothing else in Holdfast needs.
#[repr(C)]
struct Overlapped {
    internal: usize,
    internal_high: usize,
    offset: u64,
    event: HANDLE,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(name: *const u16, file: HANDLE, flags: u32) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *const c_void;
    fn CancelIoEx(file: HANDLE, io: *const Overlapped) -> i32;
    fn GetOverlappedResult(file: HANDLE, io: *const Overlapped, len: *mut u32, wait: i32) -> i32;
}

type Connect = unsafe extern "system" fn(*const u16, u32, *const c_void, u16, *const c_void, *mut HANDLE) -> i32;
type GetMessage = unsafe extern "system" fn(HANDLE, *mut MessageBuffer, u32, *mut Overlapped) -> i32;
type ReplyMessage = unsafe extern "system" fn(HANDLE, *const ReplyBuffer, u32) -> i32;

struct FltLib {
    connect: Connect,
    get_message: GetMessage,
    reply_message: ReplyMessage,
}

/// Loaded on demand, so Holdfast still starts on a Windows without a working fltlib.dll.
fn fltlib() -> Option<&'static FltLib> {
    const SEARCH_SYSTEM32_ONLY: u32 = 0x800;
    static LIB: OnceLock<Option<FltLib>> = OnceLock::new();
    LIB.get_or_init(|| {
        // SAFETY: every name ends in zero, the library is never unloaded, and each type matches fltUser.h.
        unsafe {
            let lib = LoadLibraryExW(win::wide("fltlib.dll").as_ptr(), null_mut(), SEARCH_SYSTEM32_ONLY);
            if lib.is_null() {
                return None;
            }
            let find = |name: &std::ffi::CStr| {
                let f = GetProcAddress(lib, name.as_ptr().cast());
                (!f.is_null()).then_some(f)
            };
            Some(FltLib {
                connect: std::mem::transmute::<*const c_void, Connect>(find(c"FilterConnectCommunicationPort")?),
                get_message: std::mem::transmute::<*const c_void, GetMessage>(find(c"FilterGetMessage")?),
                reply_message: std::mem::transmute::<*const c_void, ReplyMessage>(find(c"FilterReplyMessage")?),
            })
        }
    })
    .as_ref()
}

struct Port {
    lib: &'static FltLib,
    port: HANDLE,
    event: HANDLE,
}

impl Port {
    /// Nothing when the driver is not loaded, or already has a client.
    fn connect() -> Option<Self> {
        let lib = fltlib()?;
        // SAFETY: the name outlives the call, and `Drop` closes whichever handles were opened.
        unsafe {
            let mut port = Self { lib, port: null_mut(), event: CreateEventW(null(), 1, 0, null()) };
            if port.event.is_null() {
                return None;
            }
            let result = (lib.connect)(win::wide(PORT_NAME).as_ptr(), 0, null(), 0, null(), &mut port.port);
            (result == 0 && !port.port.is_null()).then_some(port)
        }
    }

    /// Waits for the next message. Nothing when stopped or disconnected.
    fn next(&self, stop: &AtomicBool) -> Option<MessageBuffer> {
        const PENDING: i32 = (0x8007_0000 | ERROR_IO_PENDING) as i32;
        // SAFETY: zero is valid for every field. A message that came up short then fails validation.
        let mut message: MessageBuffer = unsafe { std::mem::zeroed() };
        let mut io = Overlapped { internal: 0, internal_high: 0, offset: 0, event: self.event };
        // SAFETY: the kernel writes to both locals until GetOverlappedResult returns, which every path below waits for.
        unsafe {
            let result = (self.lib.get_message)(self.port, &mut message, size_of::<MessageBuffer>() as u32, &mut io);
            if result != 0 && result != PENDING {
                return None;
            }
            loop {
                match WaitForSingleObject(self.event, 250) {
                    WAIT_OBJECT_0 => break,
                    WAIT_TIMEOUT if !stop.load(Relaxed) => {}
                    _ => {
                        CancelIoEx(self.port, &io);
                        break;
                    }
                }
            }
            (GetOverlappedResult(self.port, &io, &mut 0, 1) != 0).then_some(message)
        }
    }

    fn answer_all(&self, stop: &AtomicBool, is_blocked: impl Fn(&str) -> bool) {
        while !stop.load(Relaxed) {
            let Some(message) = self.next(stop) else { return };
            if let Some(reply) = answer(&message, &is_blocked) {
                self.reply(&reply);
            }
        }
    }

    fn reply(&self, reply: &ReplyBuffer) {
        // Fails when the kernel stopped waiting, which already means allow. A lost connection shows at the next message.
        // SAFETY: the size given is the buffer's own.
        unsafe { (self.lib.reply_message)(self.port, reply, size_of::<ReplyBuffer>() as u32) };
    }
}

impl Drop for Port {
    fn drop(&mut self) {
        // SAFETY: both handles are owned here, and no request is left on them.
        unsafe {
            for handle in [self.port, self.event] {
                if !handle.is_null() {
                    CloseHandle(handle);
                }
            }
        }
    }
}

/// Answers the driver until `stop` or a disconnect. Returns quietly when the driver is not installed or not loaded.
pub fn run_client_loop(stop: &AtomicBool, is_blocked: impl Fn(&str) -> bool + Send + Sync + 'static) {
    if !is_driver_installed() {
        return;
    }
    if let Some(port) = Port::connect() {
        port.answer_all(stop, is_blocked);
    }
}

/// Lowercase paths of everything in quarantine, so a threat that comes back to the same place cannot run.
/// Restoring or deleting the item lifts the block.
static QUARANTINED: RwLock<BTreeSet<String>> = RwLock::new(BTreeSet::new());

fn is_quarantined(path: &str) -> bool {
    QUARANTINED.read().is_ok_and(|paths| paths.contains(&path.to_lowercase()))
}

/// Serves the driver for as long as the service runs. The driver starts on demand, so it is looked for again and again.
pub fn serve(stop: &'static AtomicBool) {
    // On its own thread, because reading the quarantine folder can be slow and the kernel does not wait.
    std::thread::spawn(|| {
        while !stop.load(Relaxed) {
            if is_driver_installed() {
                let paths = quarantine::list().iter().map(|i| i.path.to_string_lossy().to_lowercase()).collect();
                *QUARANTINED.write().unwrap() = paths;
            }
            std::thread::sleep(Duration::from_secs(2));
        }
    });
    while !stop.load(Relaxed) {
        run_client_loop(stop, is_quarantined);
        std::thread::sleep(Duration::from_secs(1));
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

    #[test]
    fn answers_a_raw_kernel_message_byte_for_byte() {
        // Laid out by hand from fltUserStructures.h and protocol.h, not from the structs under test.
        let path: Vec<u8> = r"\Device\HoldfastTest\drop.exe".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut raw = [0u8; 2080];
        raw[0..4].copy_from_slice(&24u32.to_le_bytes());
        raw[8..16].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        raw[16..20].copy_from_slice(&1u32.to_le_bytes());
        raw[20..24].copy_from_slice(&4242u32.to_le_bytes());
        raw[24..28].copy_from_slice(&2u32.to_le_bytes());
        raw[28..32].copy_from_slice(&(path.len() as u32 / 2).to_le_bytes());
        raw[32..32 + path.len()].copy_from_slice(&path);
        let read = |raw: &[u8; 2080]| unsafe { raw.as_ptr().cast::<MessageBuffer>().read_unaligned() };

        let reply = answer(&read(&raw), |p| p == r"\Device\HoldfastTest\drop.exe").unwrap();
        let out = unsafe { std::slice::from_raw_parts((&raw const reply).cast::<u8>(), 24) };
        assert_eq!(out[0..4], [0; 4], "status");
        assert_eq!(out[8..16], 0x1122_3344_5566_7788u64.to_le_bytes(), "message id");
        assert_eq!(out[16..24], [1, 0, 0, 0, 1, 0, 0, 0], "version 1, block");

        raw[0..4].fill(0);
        assert!(answer(&read(&raw), |_| true).is_none(), "no reply was asked for");
    }

    #[test]
    fn maps_kernel_paths_only_on_a_whole_device_name() {
        let volumes = [(r"\Device\HarddiskVolume1", "D:"), (r"\Device\HarddiskVolume3", "C:")]
            .map(|(device, drive)| (device.to_string(), drive.to_string()));
        let map = |path| map_nt_path(path, &volumes);
        assert_eq!(map(r"\Device\HarddiskVolume3\Users\ann\drop.exe").as_deref(), Some(r"C:\Users\ann\drop.exe"));
        assert_eq!(map(r"\device\harddiskvolume1\a.exe").as_deref(), Some(r"D:\a.exe"));
        for other in [r"\Device\HarddiskVolume10\a.exe", r"\Device\HarddiskVolume1", r"\Device\Mup\server\a.exe", "", "é"] {
            assert_eq!(map(other), None, "{other}");
        }
    }

    #[test]
    fn finds_the_real_system_drive() {
        let system = std::env::var("SystemDrive").unwrap();
        let (device, _) = volumes().into_iter().find(|(_, drive)| *drive == system).unwrap();
        assert_eq!(nt_to_dos_path(&format!(r"{device}\a\b.exe")), Some(format!(r"{system}\a\b.exe")));
    }

    #[test]
    fn anything_invalid_is_allowed_and_only_running_is_blocked() {
        let path = r"\Device\HoldfastTest\drop.exe";
        let good = make_req(path, FLAG_EXECUTE);
        assert_eq!(evaluate_request(&good, |p| p == path), reply(true));
        assert_eq!(evaluate_request(&make_req(path, FLAG_SCRIPT_READ | FLAG_WRITE), |_| true), reply(true));
        assert_eq!(evaluate_request(&good, |_| false), reply(false));
        assert_eq!(evaluate_request(&make_req(path, FLAG_WRITE | FLAG_RENAME), |_| true), reply(false));

        let broken: [fn(&mut ScanRequest); 7] = [
            |r| r.version = 2,
            |r| r.flags = 0,
            |r| r.flags |= 0x10,
            |r| r.path_units = 0,
            |r| r.path_units = 1024,
            |r| r.path_units = u32::MAX,
            |r| r.path[3] = 0,
        ];
        for (i, damage) in broken.iter().enumerate() {
            let mut bad = good;
            damage(&mut bad);
            assert_eq!(evaluate_request(&bad, |_| true), reply(false), "case {i}");
        }
    }

    #[test]
    fn the_client_loop_returns_when_there_is_no_driver() {
        assert!(fltlib().is_some(), "Windows has the three calls under these names");
        if is_driver_installed() {
            return; // It would really answer the driver.
        }
        assert!(Port::connect().is_none());
        run_client_loop(&AtomicBool::new(false), |_| true);
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateNamedPipeW(name: *const u16, open: u32, mode: u32, max: u32, out: u32, input: u32, wait: u32, sec: *const c_void) -> HANDLE;
        fn ReadFile(file: HANDLE, buf: *mut c_void, len: u32, read: *mut u32, io: *mut Overlapped) -> i32;
        fn WriteFile(file: HANDLE, buf: *const c_void, len: u32, written: *mut u32, io: *mut Overlapped) -> i32;
    }

    fn hresult(ok: i32) -> i32 {
        if ok != 0 { 0 } else { (0x8007_0000 | std::io::Error::last_os_error().raw_os_error().unwrap() as u32) as i32 }
    }
    unsafe extern "system" fn pipe_connect(_: *const u16, _: u32, _: *const c_void, _: u16, _: *const c_void, _: *mut HANDLE) -> i32 {
        -1
    }
    unsafe extern "system" fn pipe_get(port: HANDLE, buf: *mut MessageBuffer, len: u32, io: *mut Overlapped) -> i32 {
        hresult(unsafe { ReadFile(port, buf.cast(), len, null_mut(), io) })
    }
    unsafe extern "system" fn pipe_reply(port: HANDLE, buf: *const ReplyBuffer, len: u32) -> i32 {
        let mut io = Overlapped { internal: 0, internal_high: 0, offset: 0, event: null_mut() };
        unsafe {
            WriteFile(port, buf.cast(), len, null_mut(), &mut io);
            hresult(GetOverlappedResult(port, &io, &mut 0, 1))
        }
    }

    /// A pipe stands in for the driver's port: it takes the same overlapped reads, waits, cancels and disconnects.
    #[test]
    fn the_port_answers_waits_stops_and_notices_a_disconnect() {
        use std::io::{Read, Write};
        static PIPE: FltLib = FltLib { connect: pipe_connect, get_message: pipe_get, reply_message: pipe_reply };
        const DUPLEX_OVERLAPPED: u32 = 3 | 0x4000_0000;
        let open = |name: &str| {
            let name = format!(r"\\.\pipe\holdfast-test-{}-{name}", std::process::id());
            let port = unsafe { CreateNamedPipeW(win::wide(&name).as_ptr(), DUPLEX_OVERLAPPED, 0, 1, 4096, 4096, 0, null()) };
            let event = unsafe { CreateEventW(null(), 1, 0, null()) };
            assert!(port as isize != -1 && !event.is_null());
            let kernel = std::fs::File::options().read(true).write(true).open(name).unwrap();
            (Port { lib: &PIPE, port, event }, kernel)
        };
        let path = r"\Device\HoldfastTest\drop.exe";
        let message = |id| MessageBuffer {
            header: FilterMessageHeader { reply_length: 24, message_id: id },
            request: make_req(path, FLAG_EXECUTE),
        };
        let send = move |kernel: &mut std::fs::File, id| {
            let m = message(id);
            kernel.write_all(unsafe { std::slice::from_raw_parts((&raw const m).cast::<u8>(), 2080) }).unwrap();
            let mut reply = [0u8; 24];
            kernel.read_exact(&mut reply).unwrap();
            (u64::from_le_bytes(reply[8..16].try_into().unwrap()), reply[20])
        };

        // Longer than one 250 ms wait between messages, then the other side goes away.
        let (port, mut kernel) = open("disconnect");
        let driver = std::thread::spawn(move || {
            let first = send(&mut kernel, 7);
            std::thread::sleep(Duration::from_millis(400));
            (first, send(&mut kernel, 8))
        });
        port.answer_all(&AtomicBool::new(false), |p| p == path);
        drop(port); // Ends the other side too if the loop gave up early.
        assert_eq!(driver.join().unwrap(), ((7, 1), (8, 1)));

        // A stop ends a wait that no message will ever end.
        let (port, _kernel) = open("stop");
        let stop = AtomicBool::new(false);
        let began = Instant::now();
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(100));
                stop.store(true, Relaxed);
            });
            assert!(port.next(&stop).is_none());
        });
        assert!(began.elapsed() < Duration::from_secs(2), "took {:?}", began.elapsed());
    }
}
