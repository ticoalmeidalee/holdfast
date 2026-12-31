//! Desktop alerts. The service runs where no desktop can see it, so it records each alert as a fixed code in a feed
//! that the signed-in user's guard shows. Windows keeps notifications in its history, so they hold fixed text only:
//! codes keep names and paths out, and nothing in the feed can put other text on anyone's screen.
use crate::{store, win};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

/// Set once by the service, whose alerts go to the feed instead of a desktop.
pub static AS_SERVICE: AtomicBool = AtomicBool::new(false);
const APP_ID: &str = "Holdfast.Security";
const FEED_LINES: usize = 200;
/// A guard that starts late shows what it missed for this long, so a restart does not flood the screen.
const REPLAY_SECS: u64 = 24 * 3600;

macro_rules! alerts {
    ($($name:ident = $code:literal, $title:literal, $text:literal;)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum Alert { $($name,)* }
        impl Alert {
            pub fn code(self) -> u8 { match self { $(Alert::$name => $code,)* } }
            pub fn from_code(code: u8) -> Option<Self> { match code { $($code => Some(Alert::$name),)* _ => None } }
            pub fn text(self) -> (&'static str, &'static str) { match self { $(Alert::$name => ($title, $text),)* } }
        }
    };
}

alerts! {
    SiteBlocked = 1, "Malicious site blocked", "A site on the web blocklist was blocked. Holdfast's Activity page has the details.";
    TrustListUnreadable = 2, "Threat found but not removed", "Holdfast could not read the list of files you trust, so it left a threat in place. Holdfast's Activity page shows where.";
    Quarantined = 3, "Threat blocked", "A file was moved to quarantine. Holdfast's Activity page has the details.";
    NotRemoved = 4, "Threat found but not removed", "A threat is still on this PC. Holdfast's Activity page shows where.";
    RansomUnknown = 5, "Possible ransomware", "A decoy file was changed. Holdfast could not tell which program did it. Disconnect from the network and check your files.";
    RansomStopped = 6, "Possible ransomware stopped", "A decoy file was changed. Holdfast stopped the program that most likely did it. Check your files. Holdfast's Activity page has the details.";
    RansomRunning = 7, "Possible ransomware still running", "A decoy file was changed. Holdfast could not stop the program that most likely did it. Disconnect from the network. Holdfast's Activity page has the details.";
    WipeBlocked = 8, "Ransomware wipe blocked", "Holdfast stopped a program that tried to disable file recovery. Its Activity page has the details.";
    WipeRunning = 9, "File recovery under attack", "Holdfast could not stop a program that tried to disable file recovery. Disconnect from the network and check your PC.";
    SuspiciousUrl = 10, "Suspicious URL", "A program was started with an address on the web blocklist. Nothing was stopped. Holdfast's Activity page has the details.";
    ScriptRunning = 11, "Check a running script", "A malicious script may still be running. Holdfast's Activity page has the details.";
    SuspiciousScript = 12, "Suspicious script", "A script was started in a way attacks often use. If you did not start one, disconnect from the network and run a scan. Holdfast's Activity page has the details.";
    OpenBlocked = 13, "Threat blocked", "A file was found to be a threat as it was opened, and Holdfast now refuses to run it. Holdfast's Activity page has the details.";
    DefinitionsStale = 14, "Detection data out of date", "Holdfast has not been able to update its detection data for over three days. Check your connection, then press Update in Holdfast.";
    ServiceStopped = 15, "System protection stopped", "Holdfast's system service stopped. Protection for your account continues, but other accounts are no longer covered. Open Holdfast to turn it back on.";
    Test = 16, "Test alert", "Holdfast alerts reach this desktop. Nothing needs doing.";
}

/// Shows the alert, or records it for the signed-in user's guard when running as the service.
pub fn notify(alert: Alert) {
    if cfg!(test) {
        return;
    }
    let result = if AS_SERVICE.load(Relaxed) { record(alert).map_err(|e| e.to_string()) } else { show(alert) };
    if let Err(e) = result {
        store::log_event("warning", format!("A desktop alert could not be shown ({}): {e}", alert.text().0));
    }
}

fn feed_path() -> io::Result<PathBuf> {
    // Only administrators can write here, so nobody else can add to or fake the feed.
    Ok(win::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles)?.join("Holdfast").join("alerts.log"))
}

/// One alert per line: sequence number, Unix time, code.
fn parse(text: &str) -> Vec<(u64, u64, Alert)> {
    text.lines()
        .filter_map(|line| {
            let mut parts = line.split(' ').map(str::parse::<u64>);
            let (Some(Ok(seq)), Some(Ok(time)), Some(Ok(code)), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
                return None;
            };
            Some((seq, time, Alert::from_code(u8::try_from(code).ok()?)?))
        })
        .collect()
}

/// The feed with `alert` added, keeping the newest lines.
fn append(text: &str, alert: Alert, now: u64) -> String {
    let mut entries = parse(text);
    let seq = entries.last().map_or(1, |e| e.0 + 1);
    entries.push((seq, now, alert));
    let skip = entries.len().saturating_sub(FEED_LINES);
    entries[skip..].iter().map(|(seq, time, alert)| format!("{seq} {time} {}\n", alert.code())).collect()
}

fn record(alert: Alert) -> io::Result<()> {
    static WRITING: Mutex<()> = Mutex::new(());
    let _one = WRITING.lock().unwrap();
    let path = feed_path()?;
    store::refuse_links(&path)?;
    let old = fs::read_to_string(&path).unwrap_or_default();
    store::write_atomic(&path, append(&old, alert, store::now()).as_bytes())
}

/// Alerts after `seen` that are recent enough to show, oldest first.
fn unseen(text: &str, seen: u64, now: u64) -> Vec<(u64, Alert)> {
    parse(text).into_iter().filter(|&(seq, time, _)| seq > seen && now.saturating_sub(time) <= REPLAY_SECS).map(|(seq, _, a)| (seq, a)).collect()
}

/// Shows the service's alerts on this desktop, each once, for as long as the guard runs. Also tells the user when
/// the service stops, since this account's guard then takes over alone.
pub fn follow_service(stop: &AtomicBool) {
    let seen_path = store::data_dir().join("alerts-seen");
    let read_seen = || fs::read_to_string(&seen_path).ok().and_then(|s| s.trim().parse::<u64>().ok());
    let feed = || feed_path().and_then(|p| store::refuse_links(&p).and_then(|()| fs::read_to_string(&p))).unwrap_or_default();
    // A first start begins at the end: alerts from before this user ever ran Holdfast are not news.
    let mut seen = read_seen().unwrap_or_else(|| parse(&feed()).last().map_or(0, |e| e.0));
    let mut was_running = crate::service::running();
    while !stop.load(Relaxed) {
        // A feed rebuilt after reinstalling starts again at 1.
        let text = feed();
        if parse(&text).last().is_some_and(|e| e.0 < seen) {
            seen = 0;
        }
        for (seq, alert) in unseen(&text, seen, store::now()) {
            notify(alert);
            seen = seq;
            let _ = store::write_atomic(&seen_path, seen.to_string().as_bytes());
        }
        let running = crate::service::running();
        if was_running && !running && crate::service::is_installed() {
            notify(Alert::ServiceStopped);
        }
        was_running = running;
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// For `holdfast test-alert`: shows one alert here and reports whether Windows took it.
pub fn test() -> Result<(), String> {
    show(Alert::Test)
}

fn show(alert: Alert) -> Result<(), String> {
    use tauri_winrt_notification::Toast;
    register();
    let (title, text) = alert.text();
    Toast::new(APP_ID).title(&format!("Holdfast: {title}")).text1(text).show().map_err(|e| e.to_string())
}

/// Gives alerts Holdfast's own name and logo in place of PowerShell's. Windows reads these for programs that were not
/// installed from the Store. Once per process; a failure only costs the name and logo.
fn register() {
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Relaxed) {
        return;
    }
    let icon = store::data_dir().join("holdfast.png");
    if !icon.exists() {
        let _ = store::write_atomic(&icon, include_bytes!("../docs/brand/icon.png"));
    }
    let key = format!(r"Software\Classes\AppUserModelId\{APP_ID}");
    set_string(&key, "DisplayName", "Holdfast");
    set_string(&key, "IconUri", &icon.to_string_lossy());
}

fn set_string(key: &str, name: &str, value: &str) {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, REG_SZ, RegSetKeyValueW};
    let data = win::wide(value);
    // SAFETY: all three strings end in zero, and the size covers the value with its terminator.
    unsafe {
        RegSetKeyValueW(HKEY_CURRENT_USER, win::wide(key).as_ptr(), win::wide(name).as_ptr(), REG_SZ, data.as_ptr().cast(), (data.len() * 2) as u32);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_round_trips_and_unknown_codes_are_ignored() {
        for code in 0..=255u8 {
            if let Some(alert) = Alert::from_code(code) {
                assert_eq!(alert.code(), code);
            }
        }
        assert_eq!(Alert::from_code(15), Some(Alert::ServiceStopped));
        assert_eq!(Alert::from_code(0), None);
        assert_eq!(parse("1 100 3\n2 100 99\n3 100 3 extra\nnot a line\n4 100 4\n"), [(1, 100, Alert::Quarantined), (4, 100, Alert::NotRemoved)]);
    }

    #[test]
    fn the_feed_numbers_alerts_and_keeps_the_newest() {
        let mut feed = String::new();
        for _ in 0..FEED_LINES + 5 {
            feed = append(&feed, Alert::Quarantined, 1000);
        }
        let entries = parse(&feed);
        assert_eq!(entries.len(), FEED_LINES);
        assert_eq!(entries.first().unwrap().0, 6);
        assert_eq!(entries.last().unwrap().0, FEED_LINES as u64 + 5);
    }

    #[test]
    fn only_new_recent_alerts_are_shown_once() {
        let feed = "1 1000 3\n2 5000 4\n3 90000 8\n";
        let now = 90000 + 10;
        // 1 is over a day old, too old to replay.
        assert_eq!(unseen(feed, 0, now), [(2, Alert::NotRemoved), (3, Alert::WipeBlocked)]);
        assert_eq!(unseen(feed, 2, now), [(3, Alert::WipeBlocked)]);
        assert_eq!(unseen(feed, 3, now), []);
    }
}
