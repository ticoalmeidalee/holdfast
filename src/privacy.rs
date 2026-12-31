//! Read-only privacy checks: which apps used the camera or microphone, from the times Windows records for its
//! privacy settings, and which installed apps have updates waiting, from winget. Nothing here changes the PC.
use crate::win;
use windows_sys::Win32::System::Registry::*;

pub struct Access {
    pub device: &'static str,
    pub app: String,
    /// Unix seconds of the last use.
    pub last_used: u64,
    pub in_use: bool,
}

const STORE: &str = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

/// Every app that has used the camera or microphone for this account, in use first, then most recent.
pub fn access() -> Result<Vec<Access>, String> {
    let mut found = Vec::new();
    // A crash leaves no stop time, so an app only counts as using the device while it runs.
    let running: std::collections::HashSet<String> = win::process_ids()
        .into_iter()
        .filter_map(|p| win::Process::open(p)?.path())
        .map(|p| p.to_string_lossy().to_lowercase())
        .collect();
    for (capability, device) in [("webcam", "Camera"), ("microphone", "Microphone")] {
        let base = format!(r"{STORE}\{capability}");
        for sub in subkeys(&base)? {
            if sub == "NonPackaged" {
                let desktop = format!(r"{base}\NonPackaged");
                for app in subkeys(&desktop)? {
                    let key = format!(r"{desktop}\{app}");
                    let path = app.replace('#', r"\");
                    let mut seen = entry(device, path, qword(&key, "LastUsedTimeStart"), qword(&key, "LastUsedTimeStop"));
                    if let Some(a) = seen.as_mut() {
                        a.in_use &= running.contains(&a.app.to_lowercase());
                    }
                    found.extend(seen);
                }
            } else {
                let key = format!(r"{base}\{sub}");
                found.extend(entry(device, sub, qword(&key, "LastUsedTimeStart"), qword(&key, "LastUsedTimeStop")));
            }
        }
    }
    found.sort_by_key(|a| (!a.in_use, std::cmp::Reverse(a.last_used)));
    Ok(found)
}

/// Windows writes a start time when an app begins using the device and a stop time of zero until it ends.
/// A stop time that cannot be read never counts as in use.
fn entry(device: &'static str, app: String, start: Option<u64>, stop: Option<u64>) -> Option<Access> {
    let start = start.filter(|&t| t != 0)?; // allowed but never used
    let Some(stop) = stop else {
        let unix = (start / 10_000_000).saturating_sub(11_644_473_600);
        return Some(Access { device, app, last_used: unix, in_use: false });
    };
    let unix = |filetime: u64| (filetime / 10_000_000).saturating_sub(11_644_473_600);
    Some(Access { device, app, last_used: unix(start.max(stop)), in_use: stop == 0 || stop < start })
}

fn subkeys(path: &str) -> Result<Vec<String>, String> {
    let mut key = std::ptr::null_mut();
    // SAFETY: the path ends in zero; the key is closed below.
    match unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, win::wide(path).as_ptr(), 0, KEY_ENUMERATE_SUB_KEYS, &mut key) } {
        0 => {}
        2 => return Ok(Vec::new()), // the device was never used or asked for
        e => return Err(std::io::Error::from_raw_os_error(e as i32).to_string()),
    }
    let mut names = Vec::new();
    let mut buf = [0u16; 512];
    for index in 0.. {
        let mut len = buf.len() as u32;
        // SAFETY: the buffer holds `len` characters, and the key is open.
        let code = unsafe {
            RegEnumKeyExW(key, index, buf.as_mut_ptr(), &mut len, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut())
        };
        match code {
            0 => {}
            259 => break, // ERROR_NO_MORE_ITEMS
            // A partial list would read as "no other app used it".
            e => {
                // SAFETY: opened above.
                unsafe { RegCloseKey(key) };
                return Err(std::io::Error::from_raw_os_error(e as i32).to_string());
            }
        }
        names.push(String::from_utf16_lossy(&buf[..len as usize]));
    }
    // SAFETY: opened above.
    unsafe { RegCloseKey(key) };
    Ok(names)
}

/// None when the value is missing or unreadable, which is not the same as a recorded zero.
fn qword(key: &str, name: &str) -> Option<u64> {
    let (mut value, mut size) = (0u64, 8u32);
    // SAFETY: both strings end in zero; the output is a u64 of the stated size.
    let code = unsafe {
        RegGetValueW(HKEY_CURRENT_USER, win::wide(key).as_ptr(), win::wide(name).as_ptr(), RRF_RT_QWORD, std::ptr::null_mut(), (&mut value as *mut u64).cast(), &mut size)
    };
    (code == 0).then_some(value)
}

pub struct Update {
    pub name: String,
    pub id: String,
    pub installed: String,
    pub available: String,
}

/// Installed apps that winget knows a newer version of. Old versions are how many attacks get in.
pub fn updates() -> Result<Vec<Update>, String> {
    // The App Installer alias, by full path: a bare name is looked for beside Holdfast first.
    let winget = std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from).unwrap_or_default().join(r"Microsoft\WindowsApps\winget.exe");
    let out = win::hidden(winget)
        .args(["upgrade", "--include-unknown", "--accept-source-agreements", "--disable-interactivity"])
        .output()
        .map_err(|e| format!("winget is not available ({e}). Install App Installer from the Microsoft Store."))?;
    upgrades_from(&String::from_utf8_lossy(&out.stdout))
}

/// Only a table, or winget saying in so many words that nothing needs updating, is an answer. Anything else
/// would show as "everything is up to date" without having checked.
fn upgrades_from(text: &str) -> Result<Vec<Update>, String> {
    if let Some(found) = parse_upgrades(text) {
        return Ok(found);
    }
    if text.contains("No installed package found matching input criteria") || text.contains("No applicable upgrade found") {
        return Ok(Vec::new());
    }
    Err("winget's list of updates could not be read, so outdated apps were not checked".into())
}

/// Reads the first table of `winget upgrade`: a header, a line of dashes, then rows aligned under the header.
/// shortcut: columns are found by position, so names in wide scripts (CJK) can shift them; upgrade to the WinGet
/// COM API if that shows up in reports.
fn parse_upgrades(text: &str) -> Option<Vec<Update>> {
    let lines: Vec<&str> = text.lines().map(|l| l.rsplit('\r').next().unwrap_or(l)).collect();
    let dashes = lines.iter().position(|l| l.len() > 20 && l.trim().chars().all(|c| c == '-'))?;
    let header = lines.get(dashes.checked_sub(1)?)?;
    // A column starts where a word follows two spaces, or at the start.
    let chars: Vec<char> = header.chars().collect();
    let starts: Vec<usize> =
        (0..chars.len()).filter(|&i| chars[i] != ' ' && (i == 0 || (i >= 2 && chars[i - 1] == ' ' && chars[i - 2] == ' '))).collect();
    if starts.len() < 4 {
        return None;
    }
    let mut found = Vec::new();
    for line in &lines[dashes + 1..] {
        let row: Vec<char> = line.chars().collect();
        // The table ends at the summary line, which is shorter than the last column start.
        if row.len() <= starts[3] {
            break;
        }
        let cell = |n: usize| {
            let end = starts.get(n + 1).copied().unwrap_or(row.len()).min(row.len());
            row[starts[n].min(end)..end].iter().collect::<String>().trim().to_string()
        };
        found.push(Update { name: cell(0), id: cell(1), installed: cell(2), available: cell(3) });
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_times_become_last_use_and_in_use() {
        // 2026-01-01 00:00:00 UTC as a FILETIME.
        let t = (1_767_225_600 + 11_644_473_600) * 10_000_000;
        assert!(entry("Camera", "x".into(), Some(0), Some(0)).is_none(), "allowed but never used");
        assert!(entry("Camera", "x".into(), None, Some(0)).is_none());
        let done = entry("Camera", "x".into(), Some(t), Some(t + 600 * 10_000_000)).unwrap();
        assert_eq!((done.last_used, done.in_use), (1_767_225_600 + 600, false));
        let live = entry("Microphone", "x".into(), Some(t), Some(0)).unwrap();
        assert_eq!((live.last_used, live.in_use), (1_767_225_600, true));
        assert!(entry("Camera", "x".into(), Some(t), Some(t - 1)).unwrap().in_use, "started again after the last stop");
        assert!(!entry("Camera", "x".into(), Some(t), None).unwrap().in_use, "an unreadable stop time is not in use");
    }

    #[test]
    fn this_accounts_access_record_can_be_read() {
        assert!(access().is_ok());
    }

    #[test]
    fn the_upgrade_table_is_read_by_column() {
        let row = |a: &str, b: &str, c: &str, d: &str| format!("{a:27}{b:25}{c:17}{d:14}winget\n");
        let text = format!(
            "   - \r   \\ \r{}{}\n{}{}2 upgrades available.\n\nThe following packages have an upgrade available, but require explicit targeting for upgrade:\n",
            row("Name", "Id", "Version", "Available").replace("winget", "Source"),
            "-".repeat(89),
            row("Tailscale", "Tailscale.Tailscale", "1.104.1", "1.106.6"),
            row("Ubisoft Connect", "Ubisoft.Connect", "< 175.4.0.13459", "175.4.0.13459"),
        );
        let text = text.as_str();
        let found = parse_upgrades(text).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!((found[0].name.as_str(), found[0].id.as_str(), found[0].installed.as_str(), found[0].available.as_str()), ("Tailscale", "Tailscale.Tailscale", "1.104.1", "1.106.6"));
        assert_eq!((found[1].name.as_str(), found[1].installed.as_str()), ("Ubisoft Connect", "< 175.4.0.13459"));
        assert!(parse_upgrades("No installed package found matching input criteria.").is_none());
        assert!(upgrades_from("No installed package found matching input criteria.").unwrap().is_empty());
        assert!(upgrades_from("").is_err(), "no output is not up to date");
        assert!(upgrades_from("Failed in attempting to update the source: winget").is_err());
        assert_eq!(upgrades_from(text).unwrap().len(), 2);
    }
}
