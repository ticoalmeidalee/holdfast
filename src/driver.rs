//! Stage 3 kernel minifilter wire-protocol bridge matching `driver/protocol.h` byte-for-byte.
//! Connects to `\HoldfastScanPort` when the signed WDK minifilter (`HoldfastMini`) is installed.
//! The kernel waits 75 ms for a verdict and then allows, as does every doubt. The thread that takes requests answers from
//! memory only. Files not seen before are scanned on other threads, which answer when they finish.
use crate::engine::{self, Engine, Finding, Level, TOO_BIG, TOO_COMPLEX, Verdict};
use crate::{clam, quarantine, scan, store, win};
use rayon::{ThreadPool, ThreadPoolBuilder};
use std::collections::hash_map::{Entry, HashMap};
use std::collections::{BTreeSet, VecDeque};
use std::ffi::c_void;
use std::mem::{align_of, offset_of, size_of};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, RwLock};
use std::thread::JoinHandle;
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

/// The drive-letter path, or the kernel's own when no drive matches, of a program or script about to run.
fn about_to_run(req: &ScanRequest) -> Option<String> {
    let request = parse_request(req)?;
    // Only running is denied. Denying writes would also stop quarantine from putting a file back.
    (request.flags & (FLAG_EXECUTE | FLAG_SCRIPT_READ) != 0)
        .then(|| nt_to_dos_path(&request.nt_path).unwrap_or(request.nt_path))
}

/// Decides one request from memory. `is_blocked` must not read files: that would hold up every other request.
pub fn evaluate_request(req: &ScanRequest, is_blocked: impl Fn(&str) -> bool) -> ScanReply {
    reply(about_to_run(req).is_some_and(|path| is_blocked(&path)))
}

/// Takes the verdict on one file, true for block. May be called from any thread, and too late.
type Answer = Box<dyn FnOnce(bool) + Send>;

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

// SAFETY: a port handle may be used from any thread. Only the thread in `answer_all` waits on the event.
unsafe impl Send for Port {}
unsafe impl Sync for Port {}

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

    /// `check` gets every path that `is_blocked` lets through, and must return without waiting for the file.
    fn answer_all(self: &Arc<Self>, stop: &AtomicBool, is_blocked: impl Fn(&str) -> bool, check: impl Fn(String, Answer)) {
        while !stop.load(Relaxed) {
            let Some(message) = self.next(stop) else { return };
            let Some(mut buffer) = answer(&message, &is_blocked) else { continue };
            match about_to_run(&message.request) {
                Some(path) if buffer.reply.verdict == VERDICT_ALLOW => {
                    // Weak, so a long scan cannot keep a lost connection open. The driver accepts one at a time.
                    let port = Arc::downgrade(self);
                    check(path, Box::new(move |block| {
                        buffer.reply = reply(block);
                        if let Some(port) = port.upgrade() {
                            port.reply(&buffer);
                        }
                    }));
                }
                _ => self.reply(&buffer),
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
fn run_client_loop(stop: &AtomicBool, is_blocked: impl Fn(&str) -> bool, check: impl Fn(String, Answer)) {
    if !is_driver_installed() {
        return;
    }
    if let Some(port) = Port::connect() {
        Arc::new(port).answer_all(stop, is_blocked, check);
    }
}

/// Where to open a path from the kernel, so that Windows opens that file and not one with a similar name.
fn exact_path(path: String) -> PathBuf {
    if path.starts_with('\\') {
        return format!(r"\\?\GLOBALROOT{path}").into(); // No drive letter.
    }
    // Windows drops a dot or space at the end, among others, so a harmless `a.exe` could vouch for `a.exe `.
    // Only those get the long form, because the engine knows the Windows folder by its usual name.
    match std::path::absolute(&path) {
        Ok(same) if same.as_os_str() == path.as_str() => same,
        _ => format!(r"\\?\{path}").into(),
    }
}

/// What is known about the content of one version of a file.
enum Known {
    Checked { block: bool },
    /// Being scanned now. Windows opens a program several times to start it, and all of those wait for one scan.
    Waiting(Vec<Answer>),
}

/// Finished checks kept in memory and on disk, under 1 MB of JSON. Past this the oldest are dropped, in the order they
/// were checked and not used, and those files are scanned again.
const MAX_CHECKED: usize = 32_768;

/// Results by `scan::content_key`, which includes the detection data version, so outdated ones are never found again.
#[derive(Default)]
struct Cache {
    known: HashMap<u64, Known>,
    /// Every result worth saving with its `block`, oldest first.
    checked: VecDeque<(u64, bool)>,
    unsaved: bool,
}

impl Cache {
    /// Saved as `[Holdfast version, [[key, block], ...]]`. Anything unreadable means starting empty.
    fn load(file: &Path) -> Self {
        let mut cache = Self::default();
        let saved = std::fs::read(file).unwrap_or_default();
        if let Ok((version, checked)) = serde_json::from_slice::<(String, Vec<(u64, bool)>)>(&saved)
            && version == env!("CARGO_PKG_VERSION")
        {
            for (key, block) in checked {
                if cache.known.insert(key, Known::Checked { block }).is_none() {
                    cache.keep(key, block);
                }
            }
        }
        cache.unsaved = false;
        cache
    }

    fn keep(&mut self, key: u64, block: bool) {
        self.checked.push_back((key, block));
        self.unsaved = true;
        if self.checked.len() > MAX_CHECKED
            && let Some((oldest, _)) = self.checked.pop_front()
        {
            self.known.remove(&oldest);
        }
    }
}

/// One engine with everything it has checked. Replaced as a whole when detection data changes.
struct Content {
    engine: Engine,
    cache: Mutex<Cache>,
    /// Where `save` puts the cache. Nothing keeps it in memory only.
    file: Option<PathBuf>,
    /// Held for a whole save, so an older copy can never replace a newer one.
    saving: Mutex<()>,
    /// Lookups and scans that are queued or running.
    busy: AtomicUsize,
    report: fn(&Finding),
}

/// Counts as busy until dropped, whichever way the work ends.
struct Busy(Arc<Content>);

impl Busy {
    fn new(content: &Arc<Content>) -> Self {
        content.busy.fetch_add(1, Relaxed);
        Self(content.clone())
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.busy.fetch_sub(1, Relaxed);
    }
}

impl Content {
    fn new(engine: Engine, report: fn(&Finding), file: Option<PathBuf>) -> Arc<Self> {
        // Results without the malware rules or a hash list must never pass for full ones once those load.
        let file = file.filter(|_| engine.rules_loaded && engine.lists_loaded);
        let cache = Mutex::new(file.as_deref().map(Cache::load).unwrap_or_default());
        Arc::new(Self { engine, cache, file, saving: Mutex::new(()), busy: AtomicUsize::new(0), report })
    }

    /// Only copies under the cache lock, so a slow disk holds up no answer. After a failure the next call tries again.
    fn save(&self) {
        let Some(file) = &self.file else { return };
        let _saving = self.saving.lock().unwrap();
        let checked = {
            let mut cache = self.cache.lock().unwrap();
            if !std::mem::take(&mut cache.unsaved) {
                return;
            }
            cache.checked.clone()
        };
        let json = serde_json::to_vec(&(env!("CARGO_PKG_VERSION"), checked)).expect("numbers and booleans");
        if store::write_atomic(file, &json).is_err() {
            self.cache.lock().unwrap().unsaved = true;
        }
    }

    /// Returns at once. The answer comes from the cache or after a scan, however long that takes.
    fn check(self: &Arc<Self>, path: String, answer: Answer) {
        // Apart from the scans, so slow ones do not hold up files that were checked before.
        static LOOKUPS: LazyLock<ThreadPool> = LazyLock::new(|| pool("lookup"));
        static SCANS: LazyLock<ThreadPool> = LazyLock::new(|| pool("scan"));
        let busy = Busy::new(self);
        LOOKUPS.spawn(move || {
            let content = &busy.0;
            let path = exact_path(path);
            // Reading an online-only file would download it.
            let meta = path.metadata().ok().filter(|m| m.is_file() && !engine::is_cloud_only(m));
            // A file that cannot be read for its key cannot be scanned either.
            let key = meta.and_then(|_| scan::content_key(&path, content.engine.version).ok());
            let Some(key) = key else { return answer(false) };
            let block = match content.cache.lock().unwrap().known.entry(key) {
                Entry::Occupied(mut known) => match known.get_mut() {
                    Known::Checked { block } => *block,
                    Known::Waiting(answers) => return answers.push(answer),
                },
                Entry::Vacant(new) => {
                    new.insert(Known::Waiting(vec![answer]));
                    let busy = Busy::new(content);
                    return SCANS.spawn(move || busy.0.scan(key, &path));
                }
            };
            answer(block);
        });
    }

    fn scan(&self, key: u64, path: &Path) {
        let verdict = self.engine.scan_file(&mut self.engine.scanner(), path);
        // Suspicious files are only reported by the guard, because rules also hit honest programs.
        let block = matches!(&verdict, Verdict::Found(f) if f.level == Level::Malicious);
        // A file that was locked, for example, may be readable next time. Not fully checked still means allow.
        let retry = matches!(&verdict, Verdict::Incomplete(why) if why != TOO_BIG && why != TOO_COMPLEX);
        let before = {
            let known = &mut self.cache.lock().unwrap().known;
            if retry { known.remove(&key) } else { known.insert(key, Known::Checked { block }) }
        };
        if let Some(Known::Waiting(answers)) = before {
            answers.into_iter().for_each(|answer| answer(block));
        }
        if !retry {
            // A file that changed during the scan would leave the verdict on one version under the key of another.
            let same = scan::content_key(path, self.engine.version).is_ok_and(|now| now == key);
            let mut cache = self.cache.lock().unwrap();
            if same {
                cache.keep(key, block);
            } else {
                cache.known.remove(&key);
            }
        }
        if let Verdict::Found(f) = &verdict
            && block
        {
            (self.report)(f);
        }
    }
}

fn pool(name: &'static str) -> ThreadPool {
    ThreadPoolBuilder::new().num_threads(4).thread_name(move |i| format!("driver-{name}-{i}")).build().expect("driver threads")
}

/// Nothing until the engine has loaded, which allows everything.
static CONTENT: RwLock<Option<Arc<Content>>> = RwLock::new(None);

fn check_content(path: String, answer: Answer) {
    let content = CONTENT.read().unwrap().clone();
    match content {
        Some(content) => content.check(path, answer),
        None => answer(false),
    }
}

/// Does not claim that the first run was stopped: the kernel may have stopped waiting before the scan ended.
fn report_threat(f: &Finding) {
    store::log_event("warning", format!("Threat found as it was opened: {} ({}). The driver now refuses to run it", f.path.display(), f.threat));
}

/// Loads the engine, and again whenever detection data changed. `use_clam` is whether ClamAV answers now.
fn refresh_content(use_clam: bool, check_lists: bool) {
    let version = engine::definitions_version() ^ use_clam as u64;
    // A list that was only locked keeps its size and date, so the version never shows that it is back.
    let outdated = |e: &Engine| e.version != version || (check_lists && !e.lists_loaded && engine::lists_readable());
    if CONTENT.read().unwrap().as_ref().is_none_or(|c| outdated(&c.engine)) {
        let engine = Engine::load();
        // First, so the new one starts with everything the old one knew.
        save_content();
        let new = Content::new(engine, report_threat, Some(store::data_dir().join("driver-cache.json")));
        *CONTENT.write().unwrap() = Some(new);
    }
}

fn save_content() {
    let content = CONTENT.read().unwrap().clone();
    if let Some(content) = content {
        content.save();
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
    let refresh = std::thread::spawn(|| {
        let mut next_clam = Instant::now();
        let mut use_clam = false;
        while !stop.load(Relaxed) {
            if is_driver_installed() {
                let paths = quarantine::list().iter().map(|i| i.path.to_string_lossy().to_lowercase()).collect();
                *QUARANTINED.write().unwrap() = paths;
                let slow_checks = Instant::now() >= next_clam;
                if slow_checks {
                    use_clam = clam::is_ready();
                    next_clam = Instant::now() + Duration::from_secs(30);
                    // Here and not after each scan, so a crash costs about 30 seconds of results, which are scanned again.
                    save_content();
                }
                refresh_content(use_clam, slow_checks);
            }
            std::thread::park_timeout(Duration::from_secs(2)); // `finish` cuts it short.
        }
    });
    while !stop.load(Relaxed) {
        run_client_loop(stop, is_quarantined, check_content);
        std::thread::sleep(Duration::from_secs(1));
    }
    finish(&refresh, Duration::from_secs(3));
}

/// The last save, once `refresh` has ended and nothing is being checked, or after `wait`.
fn finish(refresh: &JoinHandle<()>, wait: Duration) {
    refresh.thread().unpark();
    let began = Instant::now();
    let idle = || refresh.is_finished() && CONTENT.read().unwrap().as_ref().is_none_or(|c| c.busy.load(Relaxed) == 0);
    while !idle() && began.elapsed() < wait {
        std::thread::sleep(Duration::from_millis(10));
    }
    // After a timeout, a check that ends later is not saved, and that file is scanned again after a restart.
    save_content();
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
    use std::io::{Read, Write};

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
        run_client_loop(&AtomicBool::new(false), |_| true, |_, answer| answer(true));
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
        unsafe {
            // Its own event, because the pipe's is shared with the read that is waiting on another thread.
            let mut io = Overlapped { internal: 0, internal_high: 0, offset: 0, event: CreateEventW(null(), 1, 0, null()) };
            WriteFile(port, buf.cast(), len, null_mut(), &mut io);
            let result = hresult(GetOverlappedResult(port, &io, &mut 0, 1));
            CloseHandle(io.event);
            result
        }
    }

    /// A pipe stands in for the driver's port: it takes the same overlapped reads, waits, cancels and disconnects.
    fn open_pipe(name: &str) -> (Arc<Port>, std::fs::File) {
        static PIPE: FltLib = FltLib { connect: pipe_connect, get_message: pipe_get, reply_message: pipe_reply };
        const DUPLEX_OVERLAPPED: u32 = 3 | 0x4000_0000;
        let name = format!(r"\\.\pipe\holdfast-test-{}-{name}", std::process::id());
        let port = unsafe { CreateNamedPipeW(win::wide(&name).as_ptr(), DUPLEX_OVERLAPPED, 0, 1, 4096, 4096, 0, null()) };
        let event = unsafe { CreateEventW(null(), 1, 0, null()) };
        assert!(port as isize != -1 && !event.is_null());
        let kernel = std::fs::File::options().read(true).write(true).open(name).unwrap();
        (Arc::new(Port { lib: &PIPE, port, event }), kernel)
    }

    fn ask(kernel: &mut std::fs::File, id: u64, path: &str, flags: u32) {
        let header = FilterMessageHeader { reply_length: 24, message_id: id };
        let m = MessageBuffer { header, request: make_req(path, flags) };
        kernel.write_all(unsafe { std::slice::from_raw_parts((&raw const m).cast::<u8>(), 2080) }).unwrap();
    }

    /// The message id and verdict of the next reply.
    fn hear(kernel: &mut std::fs::File) -> (u64, u8) {
        let mut reply = [0u8; 24];
        kernel.read_exact(&mut reply).unwrap();
        (u64::from_le_bytes(reply[8..16].try_into().unwrap()), reply[20])
    }

    #[test]
    fn the_port_answers_waits_stops_and_notices_a_disconnect() {
        let path = r"\Device\HoldfastTest\drop.exe";
        let send = move |kernel: &mut std::fs::File, id| {
            ask(kernel, id, path, FLAG_EXECUTE);
            hear(kernel)
        };

        // Longer than one 250 ms wait between messages, then the other side goes away.
        let (port, mut kernel) = open_pipe("disconnect");
        let driver = std::thread::spawn(move || {
            let first = send(&mut kernel, 7);
            std::thread::sleep(Duration::from_millis(400));
            (first, send(&mut kernel, 8))
        });
        port.answer_all(&AtomicBool::new(false), |p| p == path, |_, answer| answer(false));
        drop(port); // Ends the other side too if the loop gave up early.
        assert_eq!(driver.join().unwrap(), ((7, 1), (8, 1)));

        // A stop ends a wait that no message will ever end.
        let (port, _kernel) = open_pipe("stop");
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

    #[test]
    fn a_slow_scan_does_not_hold_up_the_next_request() {
        let (port, mut kernel) = open_pipe("slow");
        let driver = std::thread::spawn(move || {
            ask(&mut kernel, 1, r"\Device\HoldfastTest\slow.exe", FLAG_EXECUTE);
            ask(&mut kernel, 2, r"\Device\HoldfastTest\next.exe", FLAG_EXECUTE);
            [hear(&mut kernel), hear(&mut kernel)]
        });
        let slow = Mutex::new(None);
        port.answer_all(&AtomicBool::new(false), |_| false, |path, answer| {
            if path.ends_with("slow.exe") {
                *slow.lock().unwrap() = Some(answer);
            } else {
                answer(false);
                slow.lock().unwrap().take().unwrap()(true);
            }
        });
        drop(port);
        assert_eq!(driver.join().unwrap(), [(2, 0), (1, 1)]);
    }

    #[test]
    fn new_files_are_scanned_once_before_they_run() {
        use std::os::windows::fs::MetadataExt;
        static REPORTS: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!("holdfast-driver-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let threat = threat();
        let clean = "c".repeat(threat.len());
        let write = |name: &str, text: &str| {
            let path = root.join(name);
            std::fs::write(&path, text).unwrap();
            path
        };
        let (bad, script) = (write("bad.exe", &threat), write("bad.ps1", &threat));
        let good = write("good.exe", &clean);
        // Without its last dot, this name leads to a harmless file.
        write("dot.exe", &clean);
        std::fs::write(format!(r"\\?\{}\dot.exe.", root.display()), &threat).unwrap();

        let nt = |path: &Path| {
            let path = path.to_str().unwrap();
            let (device, drive) = volumes().into_iter().find(|(_, drive)| path.starts_with(drive.as_str())).unwrap();
            format!("{device}{}", &path[drive.len()..])
        };
        let mut engine = Engine::load();
        engine.use_clam = false;
        let content = Content::new(engine, |_| { REPORTS.fetch_add(1, Relaxed); }, None);
        let (port, mut kernel) = open_pipe("content");
        let client = std::thread::spawn(move || {
            port.answer_all(&AtomicBool::new(false), |_| false, |path, answer| content.check(path, answer));
        });
        let mut id = 0;
        let mut run = |path: &str, flags| {
            id += 1;
            ask(&mut kernel, id, path, flags);
            let (answered, verdict) = hear(&mut kernel);
            assert_eq!(answered, id);
            verdict as u32
        };

        assert_eq!(run(&nt(&bad), FLAG_EXECUTE), VERDICT_BLOCK);
        assert_eq!(run(&nt(&script), FLAG_SCRIPT_READ), VERDICT_BLOCK);
        assert_eq!(run(&nt(&good), FLAG_EXECUTE), VERDICT_ALLOW);
        assert_eq!(run(&nt(&bad), FLAG_WRITE), VERDICT_ALLOW, "only running is denied");
        assert_eq!(run(&nt(&root.join("missing.exe")), FLAG_EXECUTE), VERDICT_ALLOW);
        assert_eq!(run(&format!("{}.", nt(&root.join("dot.exe"))), FLAG_EXECUTE), VERDICT_BLOCK);
        assert_eq!(run(&nt(&root.join("dot.exe")), FLAG_EXECUTE), VERDICT_ALLOW);

        // The count of reports below shows that this did not scan it again.
        assert_eq!(run(&nt(&bad), FLAG_EXECUTE), VERDICT_BLOCK, "remembered");
        // Same size and times, but other content.
        let before = bad.metadata().unwrap();
        let file = std::fs::File::options().write(true).open(&bad).unwrap();
        (&file).write_all(clean.as_bytes()).unwrap();
        file.set_modified(before.modified().unwrap()).unwrap();
        drop(file);
        assert_eq!(before.last_write_time(), bad.metadata().unwrap().last_write_time());
        assert_eq!(run(&nt(&bad), FLAG_EXECUTE), VERDICT_ALLOW, "no longer a threat");
        // A changed file is a new one.
        std::fs::write(&good, format!("{threat} changed")).unwrap();
        assert_eq!(run(&nt(&good), FLAG_EXECUTE), VERDICT_BLOCK);

        // A locked file cannot be checked. That allows it, and is not remembered.
        use std::os::windows::fs::OpenOptionsExt;
        let locked = write("locked.exe", &threat);
        let lock = std::fs::File::options().read(true).share_mode(0).open(&locked).unwrap();
        assert_eq!(run(&nt(&locked), FLAG_EXECUTE), VERDICT_ALLOW);
        drop(lock);
        assert_eq!(run(&nt(&locked), FLAG_EXECUTE), VERDICT_BLOCK);

        drop(kernel);
        client.join().unwrap();
        // Reported after the answer, so the last one may take a moment.
        let began = Instant::now();
        while REPORTS.load(Relaxed) < 5 && began.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(REPORTS.load(Relaxed), 5, "one report for each threat, not for each run");
        std::fs::remove_dir_all(format!(r"\\?\{}", root.display())).unwrap();
    }

    #[test]
    fn opens_running_together_share_one_scan() {
        let path = std::env::temp_dir().join(format!("holdfast-shared-{}.exe", std::process::id()));
        std::fs::write(&path, "clean").unwrap();
        let mut engine = Engine::load();
        engine.use_clam = false;
        let content = Content::new(engine, |_| {}, None);
        let key = scan::content_key(&path, content.engine.version).unwrap();
        // As if a scan had begun, so nothing but that scan may answer.
        content.cache.lock().unwrap().known.insert(key, Known::Waiting(Vec::new()));
        let (tx, rx) = std::sync::mpsc::channel();
        for _ in 0..3 {
            let tx = tx.clone();
            content.check(path.to_str().unwrap().into(), Box::new(move |block| tx.send(block).unwrap()));
        }
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
        content.scan(key, &path);
        assert_eq!([(); 3].map(|_| rx.recv_timeout(Duration::from_secs(5)).unwrap()), [false; 3]);
        std::fs::remove_file(path).unwrap();
    }

    fn temp_folder(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("holdfast-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    /// An active scanner can take the marker file out of the test folder; put it back so the test can continue.
    fn ensure_file(path: &Path, content: &str) {
        if !path.exists() {
            std::fs::write(path, content).unwrap();
        }
    }

    /// As after a start of the service. The version is fixed because another test moves the data folder meanwhile.
    fn start(file: &Path, report: fn(&Finding)) -> Arc<Content> {
        let mut engine = Engine::load();
        (engine.use_clam, engine.rules_loaded, engine.version) = (false, true, 1);
        Content::new(engine, report, Some(file.into()))
    }

    fn blocks(content: &Arc<Content>, path: &Path) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        content.check(path.to_str().unwrap().into(), Box::new(move |block| tx.send(block).unwrap()));
        rx.recv_timeout(Duration::from_secs(30)).unwrap()
    }

    /// Results are kept just after the answer, so the last one may take a moment.
    fn kept(content: &Content, count: usize) -> VecDeque<(u64, bool)> {
        let began = Instant::now();
        loop {
            let checked = content.cache.lock().unwrap().checked.clone();
            if checked.len() >= count || began.elapsed() > Duration::from_secs(5) {
                assert_eq!(checked.len(), count);
                return checked;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The process id makes the hash new, in case this PC trusts the plain test file.
    fn threat() -> String {
        format!("{} {}", crate::engine::test_file_content(), std::process::id())
    }

    #[test]
    fn results_survive_a_restart() {
        static REPORTS: AtomicUsize = AtomicUsize::new(0);
        let count: fn(&Finding) = |_| { REPORTS.fetch_add(1, Relaxed); };
        let root = temp_folder("restart");
        let (file, bad, good) = (root.join("cache.json"), root.join("bad.exe"), root.join("good.exe"));
        std::fs::write(&bad, threat()).unwrap();
        std::fs::write(&good, "clean").unwrap();

        let first = start(&file, count);
        assert!(blocks(&first, &bad) && !blocks(&first, &good));
        let mut checked: Vec<_> = kept(&first, 2).into();
        first.save();
        drop(first);

        let second = start(&file, count);
        let mut loaded: Vec<_> = kept(&second, 2).into();
        checked.sort();
        loaded.sort();
        assert_eq!(loaded, checked);
        assert!(blocks(&second, &bad) && !blocks(&second, &good));
        kept(&second, 2);
        assert_eq!(REPORTS.load(Relaxed), 1, "not scanned again");

        // Without the malware rules, results are neither used nor saved.
        let mut engine = Engine::load();
        (engine.use_clam, engine.rules_loaded) = (false, false);
        let weak = Content::new(engine, |_| {}, Some(file.clone()));
        kept(&weak, 0);
        let saved = std::fs::read(&file).unwrap();
        assert!(!blocks(&weak, &good));
        kept(&weak, 1);
        weak.save();
        assert_eq!(std::fs::read(&file).unwrap(), saved);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_rewrite_that_keeps_size_and_times_is_scanned_again() {
        use std::os::windows::fs::MetadataExt;
        let root = temp_folder("rewrite");
        let path = root.join("app.exe");
        // Larger than both fingerprinted ends together.
        std::fs::write(&path, vec![b'c'; 20_000]).unwrap();
        let content = start(&root.join("cache.json"), |_| {});
        assert!(!blocks(&content, &path));
        kept(&content, 1);

        let before = path.metadata().unwrap();
        let mut file = std::fs::File::options().write(true).open(&path).unwrap();
        file.write_all(threat().as_bytes()).unwrap();
        file.set_modified(before.modified().unwrap()).unwrap();
        drop(file);
        let after = path.metadata().unwrap();
        let identity = |m: &std::fs::Metadata| (m.file_size(), m.last_write_time(), m.creation_time());
        assert_eq!(identity(&before), identity(&after));
        assert!(blocks(&content, &path), "the clean verdict was for other content");
        kept(&content, 2);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_file_that_changed_during_its_scan_is_not_remembered() {
        let root = temp_folder("changed");
        let path = root.join("app.exe");
        std::fs::write(&path, "before").unwrap();
        let content = start(&root.join("cache.json"), |_| {});
        let key = scan::content_key(&path, content.engine.version).unwrap();
        std::fs::write(&path, "after, and longer").unwrap();
        content.scan(key, &path);
        let cache = content.cache.lock().unwrap();
        assert!(cache.known.is_empty() && cache.checked.is_empty());
        drop(cache);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_damaged_or_unwritable_cache_file_costs_only_the_saved_results() {
        let root = temp_folder("damaged");
        let (file, bad) = (root.join("cache.json"), root.join("bad.exe"));
        std::fs::write(&bad, threat()).unwrap();
        let whole = format!(r#"["{}",[[7,true],[8,false]]]"#, env!("CARGO_PKG_VERSION"));
        std::fs::write(&file, &whole).unwrap();
        assert_eq!(kept(&start(&file, |_| {}), 2), [(7, true), (8, false)]);

        for damaged in [&whole.as_bytes()[..whole.len() - 4], b"", b"\xff\0garbage", b"{}", br#"["another version",[[7,true]]]"#] {
            std::fs::write(&file, damaged).unwrap();
            let content = start(&file, |_| {});
            kept(&content, 0);
            ensure_file(&bad, &threat());
            assert!(blocks(&content, &bad));
            let checked = kept(&content, 1);
            content.save();
            assert_eq!(kept(&start(&file, |_| {}), 1), checked, "replaced by a good one");
        }

        // A folder in its place can be neither read nor replaced.
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        let content = start(&file, |_| {});
        ensure_file(&bad, &threat());
        assert!(blocks(&content, &bad));
        let checked = kept(&content, 1);
        content.save();
        ensure_file(&bad, &threat());
        assert!(blocks(&content, &bad), "still works from memory");
        std::fs::remove_dir(&file).unwrap();
        content.save();
        assert_eq!(kept(&start(&file, |_| {}), 1), checked, "a failed save is tried again");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn nothing_changes_the_saved_results_after_the_last_save() {
        static STOP: AtomicBool = AtomicBool::new(true);
        if is_driver_installed() {
            return; // It would really answer the driver.
        }
        let root = temp_folder("shutdown");
        let (file, app) = (root.join("cache.json"), root.join("app.exe"));
        std::fs::write(&app, "clean").unwrap();
        let content = start(&file, |_| {});
        *CONTENT.write().unwrap() = Some(content.clone());
        let settled = |count| {
            let state = || (std::fs::read(&file).unwrap_or_default(), file.metadata().and_then(|m| m.modified()).ok());
            let before = state();
            std::thread::sleep(Duration::from_millis(700));
            assert!(state() == before, "written after the last save");
            assert!(!content.cache.lock().unwrap().unsaved, "changed after the last save");
            assert_eq!(Cache::load(&file).checked.len(), count);
        };

        // The answer comes before the result is kept, so a slow one holds the scan open past the stop.
        content.check(app.to_str().unwrap().into(), Box::new(|_| std::thread::sleep(Duration::from_millis(400))));
        serve(&STOP);
        settled(1);

        // The refresh thread is in the middle of a round that ends with a save.
        let late = content.clone();
        let refresh = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(400));
            late.cache.lock().unwrap().keep(1, false);
            late.save();
        });
        finish(&refresh, Duration::from_secs(3));
        settled(2);

        // A save that has to wait for another one still writes what is newest once it runs.
        let saving = content.saving.lock().unwrap();
        content.cache.lock().unwrap().keep(2, false);
        let late = content.clone();
        let save = std::thread::spawn(move || late.save());
        std::thread::sleep(Duration::from_millis(100));
        content.cache.lock().unwrap().keep(3, false);
        drop(saving);
        save.join().unwrap();
        settled(4);

        // Work that never ends does not hold up the stop.
        let _stuck = Busy::new(&content);
        content.cache.lock().unwrap().keep(4, false);
        let began = Instant::now();
        finish(&refresh, Duration::from_millis(100));
        assert!(began.elapsed() < Duration::from_secs(2), "took {:?}", began.elapsed());
        settled(5);
        *CONTENT.write().unwrap() = None;
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_hash_list_that_becomes_readable_is_used_and_leaves_no_earlier_results() {
        use sha2::{Digest, Sha256};
        use std::os::windows::fs::OpenOptionsExt;
        const CHILD: &str = "HOLDFAST_RELIST_TEST";
        // The data folder comes from the environment, which all tests share, so this one runs again as its own process.
        let Some(root) = std::env::var_os(CHILD).map(PathBuf::from) else {
            let root = temp_folder("relist");
            let done = win::hidden(std::env::current_exe().unwrap())
                .args(["--exact", "driver::tests::a_hash_list_that_becomes_readable_is_used_and_leaves_no_earlier_results"])
                .env(CHILD, &root).env("HOLDFAST_DATA", root.join("data"))
                .output().unwrap();
            std::fs::remove_dir_all(&root).unwrap();
            assert!(done.status.success(), "{}{}", String::from_utf8_lossy(&done.stdout), String::from_utf8_lossy(&done.stderr));
            return;
        };
        let mut pack: String = (0..1000).map(|i| format!("rule Fixture{i} {{ condition: false }}\n")).collect();
        pack += r#"rule Bad { meta: score = 100 strings: $a = "relist-certain" condition: $a }
                   rule Odd { meta: score = 60 strings: $a = "relist-unsure" condition: $a }"#;
        std::fs::write(engine::rules_path(), engine::compile(&pack).0.serialize().unwrap()).unwrap();
        // One is only suspicious without the list of known malware. The other is a threat, but the user trusts it.
        let (listed, trusted) = (root.join("listed.txt"), root.join("trusted.txt"));
        let lists = [("bad-hashes.txt", &listed, "relist-unsure"), ("allowed.txt", &trusted, "relist-certain")].map(|(list, path, text)| {
            std::fs::write(path, text).unwrap();
            let list = store::data_dir().join(list);
            std::fs::write(&list, store::hex(&Sha256::digest(text))).unwrap();
            list
        });
        let use_clam = clam::is_ready();
        let content = || CONTENT.read().unwrap().clone().unwrap();
        // Another program has them open and shares nothing.
        let held = lists.map(|list| std::fs::File::options().read(true).share_mode(0).open(list).unwrap());
        refresh_content(use_clam, true);
        let before = content();
        assert!(!before.engine.lists_loaded);
        assert!(!blocks(&before, &listed) && blocks(&before, &trusted));
        kept(&before, 2);
        refresh_content(use_clam, true);
        assert!(Arc::ptr_eq(&before, &content()), "nothing to gain while they are locked");

        drop(held);
        refresh_content(use_clam, false);
        assert!(Arc::ptr_eq(&before, &content()), "the version does not show it");
        refresh_content(use_clam, true);
        assert!(content().engine.lists_loaded);
        assert!(blocks(&content(), &listed) && !blocks(&content(), &trusted), "nothing is left of the earlier results");
    }

    #[test]
    fn the_cache_drops_the_oldest_results_when_full() {
        let mut cache = Cache::default();
        for key in 0..MAX_CHECKED as u64 + 2 {
            cache.known.insert(key, Known::Checked { block: false });
            cache.keep(key, false);
        }
        assert_eq!((cache.checked.len(), cache.known.len()), (MAX_CHECKED, MAX_CHECKED));
        assert!(!cache.known.contains_key(&0) && !cache.known.contains_key(&1) && cache.known.contains_key(&2));
    }
}
