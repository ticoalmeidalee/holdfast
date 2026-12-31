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
pub const APP_ID: &str = "Holdfast.Security";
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
    UpdateAvailable = 17, "Update available", "A new signed version of Holdfast is ready. Open Holdfast to install it.";
}

impl Alert {
    /// Alerts that need the user to act now. Quiet time never holds these back.
    fn urgent(self) -> bool {
        use Alert::*;
        matches!(
            self,
            TrustListUnreadable | NotRemoved | RansomUnknown | RansomRunning | WipeRunning | ScriptRunning | SuspiciousUrl | SuspiciousScript | ServiceStopped | Test
        )
    }
}

/// When this account wants alerts held back. Held alerts still go to Activity.
#[derive(serde::Serialize, serde::Deserialize, Clone, PartialEq, Debug)]
#[serde(default)]
pub struct Quiet {
    /// Unix seconds until which alerts are paused.
    pub paused_until: u64,
    /// Local hours, from and to, during which alerts are held every day. May wrap past midnight.
    pub hours: Option<(u8, u8)>,
    /// Hold alerts while a game, video or presentation is full screen.
    pub when_busy: bool,
}

impl Default for Quiet {
    fn default() -> Self {
        Quiet { paused_until: 0, hours: None, when_busy: true }
    }
}

fn quiet_path() -> PathBuf {
    store::data_dir().join("alert-settings.json")
}

pub fn quiet() -> Quiet {
    fs::read(quiet_path()).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

pub fn set_quiet(q: &Quiet) -> io::Result<()> {
    store::write_atomic(&quiet_path(), &serde_json::to_vec(q)?)
}

fn held(alert: Alert, q: &Quiet, hour: u8, now: u64, busy: bool) -> bool {
    let in_hours = q.hours.is_some_and(|(from, to)| if from <= to { (from..to).contains(&hour) } else { hour >= from || hour < to });
    !alert.urgent() && (q.paused_until > now || in_hours || (q.when_busy && busy))
}

fn local_hour() -> u8 {
    // SAFETY: fills the structure it is given.
    unsafe {
        let mut t = std::mem::zeroed();
        windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut t);
        t.wHour as u8
    }
}

/// Full-screen games, videos and presentations, as Windows itself judges them for its own notifications.
fn screen_busy() -> bool {
    use windows_sys::Win32::UI::Shell::{QUNS_BUSY, QUNS_PRESENTATION_MODE, QUNS_RUNNING_D3D_FULL_SCREEN, SHQueryUserNotificationState};
    let mut state = 0;
    // SAFETY: writes one value.
    unsafe { SHQueryUserNotificationState(&mut state) == 0 && matches!(state, QUNS_BUSY | QUNS_RUNNING_D3D_FULL_SCREEN | QUNS_PRESENTATION_MODE) }
}

/// Shows the alert, or records it for the signed-in user's guard when running as the service.
pub fn notify(alert: Alert) {
    if cfg!(test) {
        return;
    }
    if !AS_SERVICE.load(Relaxed) && held(alert, &quiet(), local_hour(), store::now(), screen_busy()) {
        store::log_event("info", format!("Alert held during quiet time: {}", alert.text().0));
        return;
    }
    let result = if AS_SERVICE.load(Relaxed) { record(alert).map_err(|e| e.to_string()) } else { show(alert) };
    if let Err(e) = result {
        store::log_event("warning", format!("A desktop alert could not be shown ({}): {e}", alert.text().0));
    }
}

/// Only administrators can write here, so nobody else can add to or fake the feed. One empty file per alert, named
/// for it: a user holding an old one open cannot stop new ones the way a shared file could be locked.
fn feed_dir() -> io::Result<PathBuf> {
    let dir = win::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles)?.join("Holdfast").join("alerts");
    store::refuse_links(&dir)?;
    Ok(dir)
}

/// The alert names in the feed, one per line.
fn read_feed() -> io::Result<String> {
    read_names(&feed_dir()?)
}

fn read_names(dir: &std::path::Path) -> io::Result<String> {
    let mut text = String::new();
    for entry in fs::read_dir(dir)? {
        text += &entry?.file_name().to_string_lossy();
        text.push('\n');
    }
    Ok(text)
}

/// One alert per line: sequence number, Unix time, code. Oldest first.
fn parse(text: &str) -> Vec<(u64, u64, Alert)> {
    let mut entries: Vec<_> = text.lines()
        .filter_map(|line| {
            let mut parts = line.split(' ').map(str::parse::<u64>);
            let (Some(Ok(seq)), Some(Ok(time)), Some(Ok(code)), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
                return None;
            };
            Some((seq, time, Alert::from_code(u8::try_from(code).ok()?)?))
        })
        .collect();
    entries.sort_unstable_by_key(|e| e.0);
    entries
}

/// The name of the next alert, and the old ones to delete so that the newest `FEED_LINES` stay.
fn append(text: &str, alert: Alert, now: u64) -> (String, Vec<String>) {
    let entries = parse(text);
    let seq = entries.last().map_or(1, |e| e.0 + 1);
    let name = |(seq, time, alert): &(u64, u64, Alert)| format!("{seq} {time} {}", alert.code());
    let drop = entries.len().saturating_sub(FEED_LINES - 1);
    (name(&(seq, now, alert)), entries[..drop].iter().map(name).collect())
}

fn record(alert: Alert) -> io::Result<()> {
    static WRITING: Mutex<()> = Mutex::new(());
    let _one = WRITING.lock().unwrap();
    record_in(&feed_dir()?, alert)
}

fn record_in(dir: &std::path::Path, alert: Alert) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    // A feed that cannot be read is an error, never an empty one: numbering again from 1 would hide later alerts.
    let (name, old) = append(&read_names(dir)?, alert, store::now());
    fs::File::create_new(dir.join(name))?;
    for name in old {
        // One a user holds open goes next time.
        let _ = fs::remove_file(dir.join(name));
    }
    Ok(())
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
    let feed = || read_feed().unwrap_or_default();
    // A first start begins at the end: alerts from before this user ever ran Holdfast are not news.
    let mut seen = read_seen().unwrap_or_else(|| parse(&feed()).last().map_or(0, |e| e.0));
    // Upgrades and uninstalls stop the service for a few seconds on purpose, so only a longer stop is news.
    let mut stopped_since = (!crate::service::running()).then(std::time::Instant::now);
    let mut told_stopped = true;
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
        if crate::service::running() {
            (stopped_since, told_stopped) = (None, false);
        } else {
            let since = *stopped_since.get_or_insert_with(std::time::Instant::now);
            if !told_stopped && since.elapsed() > Duration::from_secs(30) && crate::service::is_installed() {
                notify(Alert::ServiceStopped);
                told_stopped = true;
            }
        }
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
    win::set_user_string(&key, "DisplayName", "Holdfast");
    win::set_user_string(&key, "IconUri", &icon.to_string_lossy());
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
        let mut names: Vec<String> = Vec::new();
        for _ in 0..FEED_LINES + 5 {
            let (name, old) = append(&names.join("\n"), Alert::Quarantined, 1000);
            names.retain(|n| !old.contains(n));
            names.push(name);
            // The folder lists names in any order.
            names.reverse();
        }
        let entries = parse(&names.join("\n"));
        assert_eq!(entries.len(), FEED_LINES);
        assert_eq!(entries.first().unwrap().0, 6);
        assert_eq!(entries.last().unwrap().0, FEED_LINES as u64 + 5);
    }

    #[test]
    fn a_user_holding_an_alert_open_cannot_stop_the_next_one() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = std::env::temp_dir().join(format!("holdfast-feed-{}", std::process::id()));
        record_in(&dir, Alert::Quarantined).unwrap();
        let first = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
        let held = fs::OpenOptions::new().read(true).share_mode(0).open(&first).unwrap();
        record_in(&dir, Alert::NotRemoved).unwrap();
        let seqs: Vec<_> = parse(&read_names(&dir).unwrap()).iter().map(|e| (e.0, e.2)).collect();
        assert_eq!(seqs, [(1, Alert::Quarantined), (2, Alert::NotRemoved)]);
        drop(held);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn quiet_time_holds_routine_alerts_but_never_urgent_ones() {
        let off = Quiet { when_busy: false, ..Quiet::default() };
        assert!(!held(Alert::Quarantined, &off, 12, 100, true));
        let busy = Quiet::default();
        assert!(held(Alert::Quarantined, &busy, 12, 100, true), "full-screen game");
        assert!(!held(Alert::RansomRunning, &busy, 12, 100, true), "urgent");
        let paused = Quiet { paused_until: 200, ..off.clone() };
        assert!(held(Alert::SiteBlocked, &paused, 12, 100, false));
        assert!(!held(Alert::SiteBlocked, &paused, 12, 300, false), "pause over");
        let night = Quiet { hours: Some((22, 7)), ..off.clone() };
        assert!(held(Alert::SiteBlocked, &night, 23, 0, false) && held(Alert::SiteBlocked, &night, 3, 0, false));
        assert!(!held(Alert::SiteBlocked, &night, 7, 0, false) && !held(Alert::SiteBlocked, &night, 21, 0, false));
        let day = Quiet { hours: Some((9, 17)), ..off };
        assert!(held(Alert::SiteBlocked, &day, 9, 0, false) && !held(Alert::SiteBlocked, &day, 17, 0, false));
        assert!(!held(Alert::Test, &day, 10, 0, false), "a test must always show");
        // Each alert, by whether it needs the user to act. Nothing was stopped, or protection was lost, for the urgent ones.
        let routine = [Alert::SiteBlocked, Alert::Quarantined, Alert::RansomStopped, Alert::WipeBlocked, Alert::OpenBlocked, Alert::DefinitionsStale, Alert::UpdateAvailable];
        let all: Vec<Alert> = (0..=255).filter_map(Alert::from_code).collect();
        for alert in all {
            assert_eq!(alert.urgent(), !routine.contains(&alert), "{alert:?}");
        }
        assert_eq!(serde_json::from_str::<Quiet>("{}").unwrap(), Quiet::default(), "old or empty settings keep the defaults");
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
