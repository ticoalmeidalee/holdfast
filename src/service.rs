//! Runs the guard as a Windows service, so programs without administrator rights cannot stop it.
use crate::{guard, store, win};
use std::ffi::c_void;
use std::io;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Services::*;
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::*;

const NAME: &str = "Holdfast";
const TICK: Duration = Duration::from_millis(100);

/// Set by Windows' stop and shutdown requests.
static STOP: AtomicBool = AtomicBool::new(false);

/// Installs or removes the service, asking for administrator rights when needed. Returns what to tell the user.
pub fn command(name: &str, args: &[String]) -> Result<String, String> {
    let install = name == "install-service";
    let work = if install { install_now } else { uninstall_now };
    // The elevated copy has no terminal, so its exit code carries the Windows error back.
    if args == ["--elevated"] {
        std::process::exit(work().map_or_else(|e| e.raw_os_error().unwrap_or(ERROR_GEN_FAILURE as i32), |_| 0));
    }
    if !args.is_empty() {
        return Err(format!("{name} takes no options"));
    }
    let result = if is_admin() {
        work()
    } else {
        println!("Windows will now ask for administrator permission.");
        elevate(name)
    };
    result.map_err(|e| explain(install, &e))?;
    if install {
        return Ok("Protection now runs as a Windows service. It starts with Windows, and only an administrator can stop it.".into());
    }
    let mut done = "The Holdfast service was removed. Files it quarantined were kept.".to_string();
    if let Ok(exe) = installed_exe()
        && exe.exists()
    {
        done += &format!(" {} is still there and can be deleted by hand.", exe.display());
    }
    Ok(done)
}

fn explain(install: bool, e: &io::Error) -> String {
    let what = if install { "installed" } else { "removed" };
    match e.raw_os_error().map(|c| c as u32) {
        Some(ERROR_CANCELLED) => format!("the administrator prompt was declined, so the service was not {what}"),
        Some(ERROR_ACCESS_DENIED) => format!("the service was not {what}, because Windows refused administrator access"),
        _ => format!("the service could not be fully {what}: {e}"),
    }
}

pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin() != 0 }
}

/// Runs the same command again as administrator and waits for it.
fn elevate(name: &str) -> io::Result<()> {
    let (verb, exe) = (win::wide("runas"), win::wide(std::env::current_exe()?));
    let args = win::wide(format!("{name} --elevated"));
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    info.lpVerb = verb.as_ptr();
    info.lpFile = exe.as_ptr();
    info.lpParameters = args.as_ptr();
    let mut code = 0;
    // SAFETY: the strings outlive the call, and the process handle is checked, used and closed here.
    unsafe {
        check(ShellExecuteExW(&mut info))?;
        if info.hProcess.is_null() {
            return Err(os_error(ERROR_GEN_FAILURE));
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        let read = check(GetExitCodeProcess(info.hProcess, &mut code));
        CloseHandle(info.hProcess);
        read?;
    }
    if code == 0 { Ok(()) } else { Err(os_error(code)) }
}

fn os_error(code: u32) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn is_error(e: &io::Error, code: u32) -> bool {
    e.raw_os_error() == Some(code as i32)
}

struct Handle(SC_HANDLE);

impl Handle {
    fn new(h: SC_HANDLE) -> io::Result<Self> {
        if h.is_null() { Err(io::Error::last_os_error()) } else { Ok(Self(h)) }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn manager(access: u32) -> io::Result<Handle> {
    Handle::new(unsafe { OpenSCManagerW(null(), null(), access) })
}

fn open(manager: &Handle, access: u32) -> io::Result<Handle> {
    Handle::new(unsafe { OpenServiceW(manager.0, win::wide(NAME).as_ptr(), access) })
}

pub fn running() -> bool {
    let Ok(service) = manager(SC_MANAGER_CONNECT).and_then(|m| open(&m, SERVICE_QUERY_STATUS)) else {
        return false;
    };
    let mut status = SERVICE_STATUS::default();
    unsafe { QueryServiceStatus(service.0, &mut status) != 0 && status.dwCurrentState == SERVICE_RUNNING }
}

pub fn is_installed() -> bool {
    let found = manager(SC_MANAGER_CONNECT).and_then(|m| open(&m, SERVICE_QUERY_STATUS));
    !found.is_err_and(|e| is_error(&e, ERROR_SERVICE_DOES_NOT_EXIST))
}

/// Only administrators can write here. From a user's folder, malware could swap the file and gain full control.
fn installed_exe() -> io::Result<PathBuf> {
    Ok(win::known_folder(&FOLDERID_ProgramFiles)?.join("Holdfast").join("holdfast.exe"))
}

fn install_now() -> io::Result<()> {
    let manager = manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    let exe = installed_exe()?;
    let old = match open(&manager, SERVICE_ALL_ACCESS) {
        Ok(s) => Some(s),
        Err(e) if is_error(&e, ERROR_SERVICE_DOES_NOT_EXIST) => None,
        Err(e) => return Err(e),
    };
    if let Some(s) = &old {
        stop(s)?;
    }
    if let Err(e) = copy_to(&exe) {
        // A failed upgrade must not leave the PC without the protection it had.
        if let Some(s) = &old {
            let _ = start(s);
        }
        return Err(e);
    }
    let (name, title) = (win::wide(NAME), win::wide("Holdfast antivirus"));
    let run = win::wide(format!("\"{}\" service", exe.display()));
    // SAFETY: every string outlives the call that uses it.
    let service = unsafe {
        match old {
            Some(s) => {
                check(ChangeServiceConfigW(
                    s.0, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, run.as_ptr(),
                    null(), null_mut(), null(), null(), null(), title.as_ptr(),
                ))?;
                s
            }
            None => Handle::new(CreateServiceW(
                manager.0, name.as_ptr(), title.as_ptr(), SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, run.as_ptr(), null(), null_mut(), null(), null(), null(),
            ))?,
        }
    };
    restart_on_failure(&service)?;
    start(&service)
}

fn uninstall_now() -> io::Result<()> {
    // Restore DNS and clean VPN/AMSI on both paths; return an error if DNS or other cleanup left state behind.
    let clean = || -> Vec<String> {
        let mut left = Vec::new();
        if let Err(e) = crate::web::uninstall_cleanup() {
            let msg = format!("Web Shield DNS could not be restored: {e}");
            store::log_event("warning", format!("Uninstalling left Web Shield DNS behind: {e}"));
            left.push(msg);
        }
        if let Err(e) = crate::vpn::uninstall_cleanup() {
            let msg = format!("VPN cleanup failed: {e}");
            store::log_event("warning", format!("Uninstalling left the VPN behind: {e}"));
            left.push(msg);
        }
        if let Err(e) = crate::amsi::uninstall_cleanup() {
            let msg = format!("AMSI cleanup failed: {e}");
            store::log_event("warning", format!("Uninstalling left AMSI behind: {e}"));
            left.push(msg);
        }
        left
    };
    if !is_installed() {
        let mut left = clean();
        if let Err(e) = crate::firewall::clear() {
            left.push(format!("firewall cleanup failed: {e}"));
        }
        return if left.is_empty() { Ok(()) } else { Err(io::Error::other(left.join("; "))) };
    }
    let manager = manager(SC_MANAGER_CONNECT)?;
    let service = open(&manager, SERVICE_ALL_ACCESS)?;
    stop(&service)?;
    let mut left = clean();
    if let Err(e) = crate::firewall::clear() {
        left.push(format!("firewall cleanup failed: {e}"));
    }
    check(unsafe { DeleteService(service.0) })?;
    // Fails when this very file is running. The caller tells the user what is left.
    let exe = installed_exe()?;
    let _ = retry(|| std::fs::remove_file(&exe));
    let _ = std::fs::remove_dir(exe.parent().unwrap());
    if left.is_empty() { Ok(()) } else { Err(io::Error::other(left.join("; "))) }
}

fn copy_to(exe: &Path) -> io::Result<()> {
    let me = std::env::current_exe()?;
    if win::starts_with_ignore_case(&me, exe) {
        return Ok(());
    }
    let data = std::fs::read(me)?;
    std::fs::create_dir_all(exe.parent().unwrap())?;
    retry(|| store::write_atomic(exe, &data))
}

/// A service reports that it stopped a moment before its process ends and lets go of its file.
fn retry(mut f: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    for _ in 0..50 {
        if f().is_ok() {
            return Ok(());
        }
        std::thread::sleep(TICK);
    }
    f()
}

fn restart_on_failure(service: &Handle) -> io::Result<()> {
    let mut action = SC_ACTION { Type: SC_ACTION_RESTART, Delay: 5000 };
    let mut actions: SERVICE_FAILURE_ACTIONSW = unsafe { std::mem::zeroed() };
    actions.dwResetPeriod = 24 * 3600;
    actions.cActions = 1; // Windows repeats the last action for every later failure.
    actions.lpsaActions = &mut action;
    let also_errors = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: 1 };
    // SAFETY: both structures are locals of the type each setting expects.
    unsafe {
        check(ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS, &actions as *const _ as _))?;
        check(ChangeServiceConfig2W(service.0, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &also_errors as *const _ as _))
    }
}

fn start(service: &Handle) -> io::Result<()> {
    check(unsafe { StartServiceW(service.0, 0, null()) })?;
    wait_for(service, SERVICE_RUNNING)
}

fn stop(service: &Handle) -> io::Result<()> {
    // Retried, because a service that is still starting refuses the request.
    retry(|| {
        let mut status = SERVICE_STATUS::default();
        match check(unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) }) {
            Err(e) if !is_error(&e, ERROR_SERVICE_NOT_ACTIVE) => Err(e),
            _ => Ok(()),
        }
    })?;
    wait_for(service, SERVICE_STOPPED)
}

fn wait_for(service: &Handle, state: u32) -> io::Result<()> {
    for _ in 0..300 {
        let mut status = SERVICE_STATUS::default();
        check(unsafe { QueryServiceStatus(service.0, &mut status) })?;
        if status.dwCurrentState == state {
            return Ok(());
        }
        if status.dwCurrentState == SERVICE_STOPPED {
            return Err(os_error(ERROR_PROCESS_ABORTED));
        }
        std::thread::sleep(TICK);
    }
    Err(os_error(ERROR_SERVICE_REQUEST_TIMEOUT))
}

/// Entry point for Windows' service manager.
pub fn run() -> Result<(), String> {
    let users = win::known_folder(&FOLDERID_UserProfiles).map_err(|e| e.to_string())?;
    // The guard watches USERPROFILE. A service has no user of its own, so it gets the folder that holds them all.
    // SAFETY: no other thread exists yet.
    unsafe { std::env::set_var("USERPROFILE", users) };
    let mut name = win::wide(NAME);
    let entry = SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) };
    let table = [entry, SERVICE_TABLE_ENTRYW::default()];
    // SAFETY: the table ends with an empty entry and outlives the call, which returns once the service has stopped.
    check(unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }).map_err(|e| {
        if is_error(&e, ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            "only Windows can start the service. Use holdfast install-service".into()
        } else {
            e.to_string()
        }
    })
}

unsafe extern "system" fn on_control(control: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => STOP.store(true, Relaxed),
        SERVICE_CONTROL_INTERROGATE => {}
        _ => return ERROR_CALL_NOT_IMPLEMENTED,
    }
    NO_ERROR
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    let handle = unsafe { RegisterServiceCtrlHandlerExW(win::wide(NAME).as_ptr(), Some(on_control), null()) };
    if handle.is_null() {
        return;
    }
    let report = |state, code| {
        let status = status(state, code);
        unsafe { SetServiceStatus(handle, &status) };
    };
    let driver = std::thread::spawn(|| crate::driver::serve(&STOP));
    // Logged first, because the process may end as soon as Windows hears that the service stopped.
    let code = supervise(|| guard::run_as(true), &STOP, request_stop, |state| report(state, NO_ERROR)).map_or_else(
        |why| {
            store::log_event("warning", format!("Protection stopped: {why}"));
            ERROR_PROCESS_ABORTED // An error code makes Windows restart the service.
        },
        |_| NO_ERROR,
    );
    // Also set when the guard ended by itself, so the driver is let go of before Windows hears of the stop.
    STOP.store(true, Relaxed);
    let _ = driver.join();
    report(SERVICE_STOPPED, code);
}

fn status(state: u32, code: u32) -> SERVICE_STATUS {
    SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN } else { 0 },
        dwWin32ExitCode: code,
        dwWaitHint: if [SERVICE_START_PENDING, SERVICE_STOP_PENDING].contains(&state) { 30_000 } else { 0 },
        ..Default::default()
    }
}

/// The guard ends when this file appears in its data folder. The service's one is closed to normal users.
fn request_stop() {
    let _ = std::fs::write(store::data_dir().join("guard.stop"), "");
}

/// Runs the guard until a stop is requested, reporting each state. A guard that ends by itself is an error.
fn supervise(
    guard: impl FnOnce() -> Result<(), String> + Send + 'static,
    stop: &AtomicBool,
    request_stop: impl Fn(),
    report: impl Fn(u32),
) -> Result<(), String> {
    report(SERVICE_START_PENDING);
    let guard = std::thread::spawn(guard);
    // A guard that cannot start fails right away, and that must not look like a running service.
    std::thread::sleep(Duration::from_secs(1));
    if !guard.is_finished() {
        report(SERVICE_RUNNING);
    }
    while !guard.is_finished() && !stop.load(Relaxed) {
        std::thread::sleep(TICK);
    }
    if stop.load(Relaxed) {
        report(SERVICE_STOP_PENDING);
        for _ in 0..200 {
            if guard.is_finished() {
                break;
            }
            // Asked again each time, because a guard that is still starting clears earlier requests.
            request_stop();
            std::thread::sleep(TICK);
        }
        return Ok(());
    }
    match guard.join() {
        Ok(Ok(())) => Err("the guard ended, or another copy was already running".into()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("the guard crashed".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn stops_when_asked_even_if_the_guard_misses_the_first_request() {
        let (stop, requests) = (AtomicBool::new(false), Arc::new(Mutex::new(0)));
        let seen = requests.clone();
        let states = Mutex::new(Vec::new());
        let guard = move || {
            while *seen.lock().unwrap() < 2 {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(())
        };
        let result = supervise(guard, &stop, || *requests.lock().unwrap() += 1, |state| {
            states.lock().unwrap().push(state);
            if state == SERVICE_RUNNING {
                stop.store(true, Relaxed);
            }
        });
        assert_eq!(result, Ok(()));
        assert!(*requests.lock().unwrap() >= 2);
        assert_eq!(*states.lock().unwrap(), [SERVICE_START_PENDING, SERVICE_RUNNING, SERVICE_STOP_PENDING]);
    }

    #[test]
    fn a_guard_that_cannot_start_never_looks_like_it_is_running() {
        let not_running = |state| assert_ne!(state, SERVICE_RUNNING);
        for ending in [Ok(()), Err("no folder could be watched".to_string())] {
            assert!(supervise(move || ending, &AtomicBool::new(false), || {}, not_running).is_err());
        }
    }

    #[test]
    fn only_a_running_service_accepts_stop() {
        assert_eq!(status(SERVICE_START_PENDING, 0).dwControlsAccepted, 0);
        assert_eq!(status(SERVICE_RUNNING, 0).dwControlsAccepted, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN);
    }

    #[test]
    fn failures_are_explained() {
        assert!(explain(true, &os_error(ERROR_CANCELLED)).contains("declined"));
        assert!(explain(false, &os_error(ERROR_ACCESS_DENIED)).contains("refused administrator access"));
    }

    #[test]
    fn changes_need_administrator_rights() {
        if is_admin() {
            return; // It would really install the service.
        }
        assert!(is_error(&install_now().unwrap_err(), ERROR_ACCESS_DENIED));
        assert!(uninstall_now().is_err());
    }
}
