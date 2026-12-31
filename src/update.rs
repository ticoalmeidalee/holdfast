//! Downloads fresh detection rules. Nothing is replaced until the new set has compiled.
use crate::{clam, engine, store, win};
use std::io::{Cursor, Read};
use std::time::Duration;

const RULES_URL: &str = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip";
const MAX_AGE: Duration = Duration::from_secs(24 * 3600);

pub fn is_due() -> bool {
    due(&engine::rules_path()) || due(&crate::web::path())
}

/// Rules missing or not refreshed for over three days: worth telling the user, not just retrying.
pub fn is_stale() -> bool {
    let age = engine::rules_path().metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
    age.is_none_or(|a| a > 3 * MAX_AGE)
}

fn due(path: &std::path::Path) -> bool {
    let age = path.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
    age.is_none_or(|a| a > MAX_AGE)
}

pub fn run() -> Result<String, String> {
    let web = match refresh_domains() {
        Ok(()) => "web list updated".to_string(),
        Err(e) => {
            let message = format!("Web update failed, using cached list if available: {e}");
            store::log_event("warning", &message);
            message
        }
    };
    let zip_bytes = download(RULES_URL, "104857600", "120")?;
    update_rules(zip_bytes).map(|summary| format!("{summary}, {web}"))
}

fn refresh_domains() -> Result<(), String> {
    let malware = download("https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Malware", "8388608", "120")?;
    let mut combined = String::from_utf8(malware).map_err(|e| e.to_string())?;
    // Merge the Scam/Phishing feed when reachable; Malware already covers core phishing too.
    if let Ok(scam) = download("https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Scam", "4194304", "120")
        && let Ok(text) = std::str::from_utf8(&scam)
        && crate::web::Domains::parse(text).is_ok()
    {
        combined.push('\n');
        combined.push_str(text);
    }
    crate::web::Domains::parse(&combined)?;
    store::write_atomic(&crate::web::path(), combined.as_bytes()).map_err(|e| e.to_string())
}

pub(crate) fn download(url: &str, limit: &str, seconds: &str) -> Result<Vec<u8>, String> {
    let out = win::hidden(win::system32("curl.exe"))
        .args(["-fsSL", "--proto", "=https", "--proto-redir", "=https", "--retry", "3", "--max-time", seconds])
        .args(["--max-filesize", limit, url])
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("download failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(out.stdout)
}

fn update_rules(bytes: Vec<u8>) -> Result<String, String> {
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e| e.to_string())?;
    let name = zip.file_names().flatten().find(|n| n.ends_with(".yar")).ok_or("no rules in the download")?.into_owned();
    let mut source = String::new();
    let entry = zip.by_name(&name).map_err(|e| e.to_string())?;
    entry.take(100 << 20).read_to_string(&mut source).map_err(|e| e.to_string())?;
    let (rules, rejected) = engine::compile(&source);
    let count = rules.iter().len();
    if count < engine::MIN_RULES {
        return Err(format!("the download held only {count} usable rules, so the current set was kept"));
    }
    let bytes = rules.serialize().map_err(|e| e.to_string())?;
    store::write_atomic(&engine::rules_path(), &bytes).map_err(|e| e.to_string())?;
    let mut summary = format!("Rules updated: {count} active, {rejected} not supported");
    if clam::is_installed() {
        clam::update()?;
        summary += ", ClamAV definitions updated";
    }
    Ok(summary)
}
