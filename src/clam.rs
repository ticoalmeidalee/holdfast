//! Optional second engine: the official ClamAV build, run as its own local process.
use crate::engine::{Level, TOO_COMPLEX};
use crate::{store, vpn, win};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const ZIP_URL: &str =
    "https://github.com/Cisco-Talos/clamav/releases/download/clamav-1.5.5/clamav-1.5.5.win.x64.zip";
const ZIP_SHA256: &str = "90169f5e551010bfbd0208b50d9b2fa8988ef396cccbd46b0cc8cae03e22a4a4";
const PORT: u16 = 33917;
/// ClamAV gives up on a file after a minute, so older leftovers belong to no scan.
const LEFTOVER: Duration = Duration::from_secs(3600);

fn dir() -> PathBuf {
    store::data_dir().join("clamav")
}

pub fn is_installed() -> bool {
    dir().join("clamd.exe").exists() && database_files().iter().any(|p| p.exists())
}

pub fn database_files() -> Vec<PathBuf> {
    let db = dir().join("database");
    ["main.cvd", "main.cld", "daily.cvd", "daily.cld", "bytecode.cvd", "bytecode.cld"].map(|f| db.join(f)).into()
}

pub fn install(status: &dyn Fn(&str)) -> Result<(), String> {
    let err = |e: io::Error| e.to_string();
    let staging = store::data_dir().join("clamav-staging");
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging).map_err(err)?;
    let archive = staging.join("clamav.zip");
    status("Downloading ClamAV (226 MB)");
    let ok = win::hidden(win::system32("curl.exe"))
        .args(["-fsSL", "--proto", "=https", "--proto-redir", "=https", "--retry", "3", "-o"])
        .arg(&archive)
        .arg(ZIP_URL)
        .status()
        .map_err(err)?;
    if !ok.success() {
        return Err(format!("the ClamAV download failed ({ok})"));
    }
    status("Checking and unpacking ClamAV");
    let mut hash = Sha256::new();
    io::copy(&mut File::open(&archive).map_err(err)?, &mut hash).map_err(err)?;
    if store::hex(&hash.finalize()) != ZIP_SHA256 {
        let _ = fs::remove_dir_all(&staging);
        return Err("the ClamAV download does not match the official release, so it was discarded".into());
    }
    let mut zip = zip::ZipArchive::new(File::open(&archive).map_err(err)?).map_err(|e| e.to_string())?;
    zip.extract(&staging).map_err(|e| e.to_string())?;
    drop(zip);
    let unpacked = fs::read_dir(&staging)
        .map_err(err)?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.join("clamd.exe").exists())
        .ok_or("clamd.exe is missing from the ClamAV package")?;
    fs::create_dir_all(unpacked.join("database")).map_err(err)?;
    let _ = fs::remove_dir_all(dir());
    fs::rename(&unpacked, dir()).map_err(err)?;
    let _ = fs::remove_dir_all(&staging);
    status("Downloading ClamAV definitions");
    update()?;
    status("Starting ClamAV");
    start()
}

pub fn update() -> Result<(), String> {
    let db = dir().join("database");
    let conf = format!("DatabaseDirectory \"{}\"\nDatabaseMirror database.clamav.net\n", db.display());
    store::write_atomic(&dir().join("freshclam.conf"), conf.as_bytes()).map_err(|e| e.to_string())?;
    let out = win::hidden(dir().join("freshclam.exe"))
        .current_dir(dir())
        .arg("--stdout")
        .arg("--config-file")
        .arg(dir().join("freshclam.conf"))
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        let text = String::from_utf8_lossy(&out.stdout);
        return Err(format!("ClamAV update failed: {}", text.lines().last().unwrap_or("no output")));
    }
    let _ = command(b"zRELOAD\0", Duration::from_secs(5));
    Ok(())
}

/// Deletes unpacked copies of the user's files that interrupted scans left behind.
/// One that another program holds open stays until the next time.
fn clear_temp(temp: &Path, older_than: Duration) {
    for entry in fs::read_dir(temp).into_iter().flatten().flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        let age = meta.modified().ok().and_then(|t| t.elapsed().ok()).unwrap_or_default();
        if age >= older_than {
            let _ = if meta.is_file() { fs::remove_file(entry.path()) } else { fs::remove_dir_all(entry.path()) };
        }
    }
}

/// Only while ClamAV is not running.
fn prepare_temp(temp: &Path) -> io::Result<()> {
    clear_temp(temp, Duration::ZERO);
    fs::create_dir_all(temp)?;
    vpn::make_folder_private(temp)
}

/// Starts ClamAV if needed and waits for it to load its definitions.
pub fn start() -> Result<(), String> {
    if !is_installed() {
        return Ok(());
    }
    // One starter at a time, or the app and the guard would each launch a 1 GB copy.
    let lock = File::create(store::data_dir().join("clamav.lock")).map_err(|e| e.to_string())?;
    lock.lock().map_err(|e| e.to_string())?;
    // Its own temp folder: in the Windows one, the guard would scan everything ClamAV unpacks.
    let temp = dir().join("temp");
    // It accepts connections but does not answer while it reloads definitions.
    if connect(Duration::from_secs(1)).is_ok() {
        clear_temp(&temp, LEFTOVER);
        return match command(b"zPING\0", Duration::from_secs(120)) {
            Ok(r) if r == "PONG" => Ok(()),
            _ => Err("ClamAV is running but not answering".into()),
        };
    }
    // Also after a crash, which is when scans leave the most behind.
    prepare_temp(&temp).map_err(|e| format!("its temp folder could not be closed to other users: {e}"))?;
    let conf = format!(
        "DatabaseDirectory \"{}\"\nTCPSocket {PORT}\nTCPAddr 127.0.0.1\nStreamMaxLength 130M\nMaxScanSize 400M\n\
         MaxFileSize 130M\nConcurrentDatabaseReload no\nForeground yes\n\
         TemporaryDirectory \"{}\"\nMaxScanTime 60000\nAlertExceedsMax yes\n",
        dir().join("database").display(),
        temp.display()
    );
    store::write_atomic(&dir().join("clamd.conf"), conf.as_bytes()).map_err(|e| e.to_string())?;
    let mut child = win::hidden(dir().join("clamd.exe"))
        .current_dir(dir())
        .arg("--config-file")
        .arg(dir().join("clamd.conf"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let began = Instant::now();
    while began.elapsed() < Duration::from_secs(180) {
        if is_ready() {
            return Ok(());
        }
        if let Ok(Some(code)) = child.try_wait() {
            return Err(format!("ClamAV stopped while starting ({code})"));
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    let _ = child.kill();
    Err("ClamAV took too long to start".into())
}

pub fn stop() {
    let _ = command(b"zSHUTDOWN\0", Duration::from_secs(5));
}

pub fn is_ready() -> bool {
    dir().exists() && command(b"zPING\0", Duration::from_secs(5)).is_ok_and(|r| r == "PONG")
}

fn connect(timeout: Duration) -> io::Result<TcpStream> {
    let s = TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], PORT)), Duration::from_millis(500))?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    Ok(s)
}

fn reply(mut s: TcpStream) -> io::Result<String> {
    let mut out = Vec::new();
    s.read_to_end(&mut out)?;
    Ok(String::from_utf8_lossy(&out).trim_end_matches('\0').trim().to_owned())
}

fn command(cmd: &[u8], timeout: Duration) -> io::Result<String> {
    let mut s = connect(timeout)?;
    s.write_all(cmd)?;
    reply(s)
}

pub fn scan(data: &[u8]) -> io::Result<Option<(String, Level)>> {
    parse(&exchange(data).map_err(|e| io::Error::other(format!("ClamAV did not answer: {e}")))?)
}

fn exchange(data: &[u8]) -> io::Result<String> {
    let mut s = connect(Duration::from_secs(120))?;
    s.write_all(b"zINSTREAM\0")?;
    for chunk in data.chunks(1 << 20) {
        s.write_all(&(chunk.len() as u32).to_be_bytes())?;
        s.write_all(chunk)?;
    }
    s.write_all(&[0; 4])?;
    reply(s)
}

fn parse(reply: &str) -> io::Result<Option<(String, Level)>> {
    if reply == "stream: OK" {
        return Ok(None);
    }
    let name = reply.strip_prefix("stream: ").and_then(|r| r.strip_suffix(" FOUND"));
    let name = name.ok_or_else(|| io::Error::other(reply.to_owned()))?;
    if name.starts_with("Heuristics.Limits.Exceeded") {
        return Err(io::Error::other(TOO_COMPLEX));
    }
    // Guesses and "unwanted app" labels are reported, not removed.
    let guess = name.starts_with("Heuristics.") || name.starts_with("PUA.");
    Ok(Some((format!("{name} (ClamAV)"), if guess { Level::Suspicious } else { Level::Malicious })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;

    #[test]
    fn leftovers_of_interrupted_scans_are_deleted_and_new_ones_are_private() {
        let temp = std::env::temp_dir().join(format!("holdfast-clam-{}", std::process::id()));
        fs::create_dir_all(temp.join("scan.1\\inner")).unwrap();
        fs::write(temp.join("scan.1\\inner\\letter.txt"), "private").unwrap();
        fs::write(temp.join("old.tmp"), "private").unwrap();
        fs::write(temp.join("new.tmp"), "being scanned").unwrap();
        let old = std::time::SystemTime::now() - LEFTOVER * 2;
        File::options().write(true).open(temp.join("old.tmp")).unwrap().set_modified(old).unwrap();

        clear_temp(&temp, LEFTOVER);
        assert!(!temp.join("old.tmp").exists(), "left over from a scan that ended long ago");
        assert!(temp.join("new.tmp").exists() && temp.join("scan.1").exists(), "a running scan keeps its files");

        prepare_temp(&temp).unwrap();
        assert_eq!(fs::read_dir(&temp).unwrap().count(), 0, "nothing survives a start");
        let folder = vpn::security(&temp, DACL_SECURITY_INFORMATION).unwrap();
        assert!(folder.starts_with("D:P") && folder.matches('(').count() == 3, "{folder}");
        fs::write(temp.join("unpacked.txt"), "private").unwrap();
        let file = vpn::security(&temp.join("unpacked.txt"), DACL_SECURITY_INFORMATION).unwrap();
        assert_eq!(file.matches('(').count(), 3, "{file}");
        fs::remove_dir_all(&temp).unwrap();
        prepare_temp(&temp).unwrap();
        fs::remove_dir_all(&temp).unwrap();
    }

    #[test]
    fn replies() {
        // Reply formats from the clamd manual.
        assert!(parse("stream: OK").unwrap().is_none());
        assert_eq!(parse("stream: Win.Test.EICAR_HDB-1 FOUND").unwrap().unwrap().1, Level::Malicious);
        assert_eq!(parse("stream: Heuristics.Phishing.Email FOUND").unwrap().unwrap().1, Level::Suspicious);
        assert!(parse("INSTREAM size limit exceeded. ERROR").is_err());
        assert!(parse("stream: Heuristics.Limits.Exceeded.MaxScanTime FOUND").is_err());
        assert!(parse("").is_err(), "a dropped connection is not a clean result");
    }
}
