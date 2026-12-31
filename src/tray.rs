//! The tray icon of the signed-in user's guard: open Holdfast, or pause and resume alerts.
use crate::{notifications, store, win};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

const CALLBACK: u32 = WM_APP + 1;
const OPEN: usize = 1;
const PAUSE: usize = 2;
const RESUME: usize = 3;
static STOP: OnceLock<Arc<AtomicBool>> = OnceLock::new();
static RESTARTED: OnceLock<u32> = OnceLock::new();

/// Shows the icon until `stop` is set. Runs its own message loop, so call it on a thread of its own.
pub fn run(stop: Arc<AtomicBool>) {
    let _ = STOP.set(stop);
    let class = win::wide("HoldfastTray");
    // SAFETY: plain Win32 window setup; every pointer passed lives until the loop below ends.
    unsafe {
        let module = GetModuleHandleW(std::ptr::null());
        let wc = WNDCLASSW { lpfnWndProc: Some(proc), hInstance: module, lpszClassName: class.as_ptr(), ..std::mem::zeroed() };
        RegisterClassW(&wc);
        // Explorer sends this after it restarts, when every tray icon has to be added again.
        let _ = RESTARTED.set(RegisterWindowMessageW(win::wide("TaskbarCreated").as_ptr()));
        let hwnd = CreateWindowExW(0, class.as_ptr(), class.as_ptr(), 0, 0, 0, 0, 0, std::ptr::null_mut(), std::ptr::null_mut(), module, std::ptr::null());
        if hwnd.is_null() || !show(hwnd, NIM_ADD) {
            store::log_event("warning", "The Holdfast tray icon could not be shown. Protection is not affected.");
        }
        SetTimer(hwnd, 1, 1000, None);
        let mut msg = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            DispatchMessageW(&msg);
        }
    }
}

/// The logo as an icon, made once. Windows reads PNG icon images directly.
pub fn icon() -> HICON {
    static ICON: OnceLock<usize> = OnceLock::new();
    let png = include_bytes!("../docs/brand/icon.png");
    // SAFETY: the buffer is a complete PNG of the stated length.
    *ICON.get_or_init(|| unsafe { CreateIconFromResourceEx(png.as_ptr(), png.len() as u32, 1, 0x0003_0000, 32, 32, LR_DEFAULTCOLOR) } as usize) as HICON
}

unsafe fn show(hwnd: HWND, action: u32) -> bool {
    let mut data: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    data.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = hwnd;
    data.uID = 1;
    data.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    data.uCallbackMessage = CALLBACK;
    data.hIcon = icon();
    let paused = notifications::quiet().paused_until > store::now();
    let tip = win::wide(if paused { "Holdfast: alerts paused" } else { "Holdfast" });
    data.szTip[..tip.len()].copy_from_slice(&tip);
    // SAFETY: the structure is filled in as the call expects.
    unsafe { Shell_NotifyIconW(action, &data) != 0 }
}

unsafe extern "system" fn proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // SAFETY: called by Windows on this window's thread with valid arguments.
    unsafe {
        match msg {
            WM_TIMER if STOP.get().is_some_and(|s| s.load(Relaxed)) => {
                DestroyWindow(hwnd);
            }
            WM_DESTROY => {
                show(hwnd, NIM_DELETE);
                PostQuitMessage(0);
            }
            CALLBACK => match lparam as u32 & 0xffff {
                WM_LBUTTONUP => choose(hwnd, OPEN),
                WM_RBUTTONUP | WM_CONTEXTMENU => menu(hwnd),
                _ => {}
            },
            m if Some(&m) == RESTARTED.get() => {
                show(hwnd, NIM_ADD);
            }
            _ => return DefWindowProcW(hwnd, msg, wparam, lparam),
        }
        0
    }
}

unsafe fn menu(hwnd: HWND) {
    // SAFETY: the menu is created, shown and destroyed here, on the window's own thread.
    unsafe {
        let menu = CreatePopupMenu();
        AppendMenuW(menu, MF_STRING, OPEN, win::wide("Open Holdfast").as_ptr());
        if notifications::quiet().paused_until > store::now() {
            AppendMenuW(menu, MF_STRING, RESUME, win::wide("Resume alerts").as_ptr());
        } else {
            AppendMenuW(menu, MF_STRING, PAUSE, win::wide("Pause alerts for 1 hour").as_ptr());
        }
        let mut at = POINT { x: 0, y: 0 };
        GetCursorPos(&mut at);
        // Without this the menu stays open after clicking elsewhere.
        SetForegroundWindow(hwnd);
        let picked = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, at.x, at.y, 0, hwnd, std::ptr::null());
        DestroyMenu(menu);
        choose(hwnd, picked as usize);
    }
}

unsafe fn choose(hwnd: HWND, item: usize) {
    match item {
        OPEN => {
            if let Ok(exe) = std::env::current_exe() {
                let _ = std::process::Command::new(exe).spawn();
            }
        }
        PAUSE | RESUME => {
            let mut q = notifications::quiet();
            q.paused_until = if item == PAUSE { store::now() + 3600 } else { 0 };
            if let Err(e) = notifications::set_quiet(&q) {
                store::log_event("warning", format!("Alert pause could not be saved: {e}"));
            }
            // SAFETY: same window, same thread.
            unsafe { show(hwnd, NIM_MODIFY) };
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_logo_makes_an_icon() {
        assert!(!super::icon().is_null());
    }
}
