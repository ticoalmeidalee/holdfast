//! Downloads fresh detection rules. Nothing is replaced until the new set has compiled.
use crate::{clam, engine, store, win};
use std::io::{Cursor, Read};
use std::time::Duration;

const RULES_URL: &str = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip";
const MAX_AGE: Duration = Duration::from_secs(24 * 3600);

pub fn is_due() -> bool {
    let age = engine::rules_path().metadata().and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
    age.is_none_or(|a| a > MAX_AGE)
}

pub fn run() -> Result<String, String> {
    let out = win::hidden(win::system32("curl.exe"))
        .args(["-fsSL", "--proto", "=https", "--proto-redir", "=https", "--retry", "3", "--max-time", "120"])
        .arg(RULES_URL)
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(format!("the rules download failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
    }
    let mut zip = zip::ZipArchive::new(Cursor::new(out.stdout)).map_err(|e| e.to_string())?;
    let name = zip.file_names().flatten().find(|n| n.ends_with(".yar")).ok_or("no rules in the download")?.into_owned();
    let mut source = String::new();
    let entry = zip.by_name(&name).map_err(|e| e.to_string())?;
    entry.take(100 << 20).read_to_string(&mut source).map_err(|e| e.to_string())?;
    let (rules, rejected) = engine::compile(&source);
    let count = rules.iter().len();
    if count < 1000 {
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
