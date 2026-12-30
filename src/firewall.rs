//! Windows Firewall COM via inbox Windows PowerShell. Paths never enter script source.
use crate::{service, store, win};
use sha2::{Digest, Sha256};
use std::{io, path::Path};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, ERROR_CANCELLED, ERROR_GEN_FAILURE};
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject};
use windows_sys::Win32::UI::Shell::{SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};

const PREFIX: &str = "Holdfast block ";
const ELEVATED: &str = "--elevated";
const USAGE: &str = "use holdfast firewall list, unblock <path> or clear";

fn rule_name(path: &Path) -> String {
    let hash = Sha256::digest(path.to_string_lossy().to_lowercase().as_bytes());
    format!("{PREFIX}{}", store::hex(&hash))
}

const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$rules = (New-Object -ComObject HNetCfg.FwPolicy2).Rules
if ($env:HF_ACTION -eq 'list') {
    $apps = @($rules | Where-Object {
        $_.Name.StartsWith($env:HF_PREFIX) -and $_.Grouping -eq 'Holdfast' -and $_.ApplicationName -and $_.Enabled -and $_.Action -eq 0
    } | ForEach-Object ApplicationName | Sort-Object -Unique)
    if ($apps.Count -eq 0) { '[]' } else { $apps | ConvertTo-Json -Compress }
    exit 0
}
if ($env:HF_ACTION -eq 'clear') {
    $names = @($rules | Where-Object { $_.Name.StartsWith($env:HF_PREFIX) -and $_.Grouping -eq 'Holdfast' } | ForEach-Object Name)
    foreach ($name in $names) { $rules.Remove($name) }
    exit 0
}
foreach ($dir in 1,2) {
    $name = $env:HF_NAME + '-' + $dir
    $existing = @($rules | Where-Object { $_.Name -eq $name -and $_.Grouping -eq 'Holdfast' })
    if ($env:HF_ACTION -eq 'remove') {
        foreach ($item in $existing) { $rules.Remove($item.Name) }
    } else {
        $valid = @($existing | Where-Object {
            $_.ApplicationName -eq $env:HF_PROGRAM -and $_.Direction -eq $dir -and $_.Action -eq 0 -and $_.Enabled -and $_.Profiles -eq 2147483647
        })
        if ($existing.Count -gt 0 -and $valid.Count -eq 0) {
            foreach ($item in $existing) { $rules.Remove($item.Name) }
            $existing = @()
        }
        if (!$existing.Count) {
            $rule = New-Object -ComObject HNetCfg.FWRule
            $rule.Name = $name
            $rule.Grouping = 'Holdfast'
            $rule.ApplicationName = $env:HF_PROGRAM
            $rule.Direction = $dir
            $rule.Action = 0
            $rule.Profiles = 2147483647
            $rule.Enabled = $true
            $rules.Add($rule)
        }
    }
}
"#;

pub fn command(args: &[String]) -> Result<String, String> {
    let mut parts: Vec<&str> = args.iter().map(String::as_str).collect();
    if parts.last() == Some(&ELEVATED) {
        parts.pop();
        let code = work_elevated(&parts).map_or_else(
            |e| {
                store::log_event("warning", format!("Firewall {} failed: {e}", parts.first().unwrap_or(&"")));
                e.raw_os_error().filter(|&c| c != 0 && c != ERROR_CANCELLED as i32).unwrap_or(ERROR_GEN_FAILURE as i32)
            },
            |_| 0,
        );
        std::process::exit(code);
    }
    match parts[..] {
        ["list"] => {
            let apps = list()?;
            if apps.is_empty() {
                Ok("No programs are blocked by Holdfast in Windows Firewall.".into())
            } else {
                Ok(apps.join("\n"))
            }
        }
        ["unblock", path] => unblock_elevated(Path::new(path)),
        ["clear"] => clear_elevated(),
        _ => Err(USAGE.into()),
    }
}

pub fn list() -> Result<Vec<String>, String> {
    let out = win::hidden(win::system32(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .env("HF_PREFIX", PREFIX)
        .env("HF_ACTION", "list")
        .output()
        .map_err(|e| e.to_string())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_owned());
    }
    parse_app_list(&String::from_utf8_lossy(&out.stdout))
}

pub fn parse_app_list(json: &str) -> Result<Vec<String>, String> {
    let trimmed = json.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|e| format!("invalid firewall list: {e}"))
    } else {
        let one: String = serde_json::from_str(trimmed).map_err(|e| format!("invalid firewall item: {e}"))?;
        Ok(vec![one])
    }
}

pub fn unblock_elevated(path: &Path) -> Result<String, String> {
    if service::is_admin() {
        change("remove", path).map_err(|e| e.to_string())?;
    } else {
        println!("Windows will now ask for administrator permission.");
        elevate(&["unblock", &path.to_string_lossy()]).map_err(|e| explain(&e))?;
    }
    Ok(format!("Removed Holdfast firewall rules for {}.", path.display()))
}

pub fn clear_elevated() -> Result<String, String> {
    if service::is_admin() {
        clear().map_err(|e| e.to_string())?;
    } else {
        println!("Windows will now ask for administrator permission.");
        elevate(&["clear"]).map_err(|e| explain(&e))?;
    }
    Ok("Cleared all Holdfast firewall rules.".into())
}

fn work_elevated(args: &[&str]) -> io::Result<()> {
    match args {
        ["unblock", path] => change("remove", Path::new(path)),
        ["clear"] => clear(),
        _ => Err(io::Error::other(USAGE)),
    }
}

fn change(action: &str, path: &Path) -> io::Result<()> {
    if !service::is_admin() {
        return Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
    }
    if cfg!(test) {
        return Ok(());
    }
    let out = win::hidden(win::system32(r"WindowsPowerShell\v1.0\powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .env("HF_PROGRAM", path)
        .env("HF_NAME", rule_name(path))
        .env("HF_PREFIX", PREFIX)
        .env("HF_ACTION", action)
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(String::from_utf8_lossy(&out.stderr).trim().to_owned()));
    }
    Ok(())
}

fn apply(action: &str, path: &Path) {
    if let Err(e) = change(action, path) {
        store::log_event("warning", format!("Firewall could not {action} rules for {}: {e}", path.display()));
    }
}

pub fn block(path: &Path) {
    apply("add", path);
}

pub fn remove(path: &Path) {
    apply("remove", path);
}

pub fn clear() -> io::Result<()> {
    change("clear", Path::new(""))
}

fn explain(e: &io::Error) -> String {
    match e.raw_os_error().map(|c| c as u32) {
        Some(ERROR_CANCELLED) => "the administrator prompt was declined, so firewall rules did not change".into(),
        Some(ERROR_ACCESS_DENIED) => "Windows refused administrator access".into(),
        Some(ERROR_GEN_FAILURE) => "firewall update failed. Holdfast's activity list has the details".into(),
        _ => e.to_string(),
    }
}

fn elevate(args: &[&str]) -> io::Result<()> {
    let quoted: String = args.iter().map(|a| format!("\"{a}\" ")).collect();
    let full = format!("firewall {quoted}{ELEVATED}");
    let (verb, exe, params) = (win::wide("runas"), win::wide(std::env::current_exe()?), win::wide(full));
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    info.lpVerb = verb.as_ptr();
    info.lpFile = exe.as_ptr();
    info.lpParameters = params.as_ptr();
    let mut code = 0;
    // SAFETY: strings outlive the call; handle is checked, waited on, and closed here.
    unsafe {
        if ShellExecuteExW(&mut info) == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.hProcess.is_null() {
            return Err(io::Error::from_raw_os_error(ERROR_GEN_FAILURE as i32));
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        let read = GetExitCodeProcess(info.hProcess, &mut code);
        let err = io::Error::last_os_error();
        CloseHandle(info.hProcess);
        if read == 0 {
            return Err(err);
        }
    }
    if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_lifecycle_with_fake_rules() {
        // Replace both COM constructors. No real firewall objects are created.
        let fake = SCRIPT.replace("(New-Object -ComObject HNetCfg.FwPolicy2).Rules", "$collection")
            .replace("New-Object -ComObject HNetCfg.FWRule", "@{}")
            .replace("$rules.Remove($item.Name)", "$rules.Remove($item)")
            .replace("$rules.Remove($name)", "$rules.Remove(@($rules | Where-Object { $_.Name -eq $name })[0])")
            .replace("exit 0", "return");
        assert!(!fake.contains("ComObject"));
        let script = format!(r#"
            $collection = New-Object System.Collections.ArrayList
            function ChangeRules {{ {fake} }}
            $env:HF_ACTION = 'add'
            ChangeRules
            ChangeRules
            if ($collection.Count -ne 2 -or $collection[0].ApplicationName -ne 'C:\A B\app.exe' -or
                $collection[0].Direction -ne 1 -or $collection[1].Direction -ne 2 -or
                $collection[0].Action -ne 0 -or !$collection[1].Enabled) {{ exit 1 }}
            $env:HF_ACTION = 'list'
            $listed = ChangeRules
            if ($listed -ne '"C:\\A B\\app.exe"') {{ exit 4 }}
            $env:HF_ACTION = 'remove'
            ChangeRules
            if ($collection.Count -ne 0) {{ exit 2 }}
            $env:HF_ACTION = 'add'
            ChangeRules
            $collection.Add(@{{Name='Other'; Grouping='Other'}})
            $env:HF_ACTION = 'clear'
            ChangeRules
            if ($collection.Count -ne 1 -or $collection[0].Name -ne 'Other') {{ exit 3 }}
        "#);
        let output = win::hidden(win::system32(r"WindowsPowerShell\v1.0\powershell.exe"))
            .args(["-NoProfile", "-NonInteractive", "-Command", &script])
            .env("HF_PROGRAM", r"C:\A B\app.exe").env("HF_NAME", "Holdfast block test").env("HF_PREFIX", PREFIX)
            .output().unwrap();
        assert!(output.status.success(), "{:?}", output);
    }

    #[test]
    fn rules_are_scoped_and_stable() {
        let path = Path::new(r"C:\A B\app.exe");
        assert_eq!(rule_name(path), rule_name(Path::new(r"c:\a b\APP.exe")));
        assert_ne!(rule_name(path), rule_name(Path::new(r"C:\other.exe")));
        assert!(rule_name(path).starts_with(PREFIX));
    }

    #[test]
    fn parses_firewall_app_list_variants() {
        assert!(parse_app_list("").unwrap().is_empty());
        assert!(parse_app_list("[]").unwrap().is_empty());
        assert_eq!(parse_app_list(r#""C:\\a.exe""#).unwrap(), vec![r"C:\a.exe"]);
        assert_eq!(parse_app_list(r#"["C:\\a.exe","C:\\b.exe"]"#).unwrap(), vec![r"C:\a.exe", r"C:\b.exe"]);
    }
}
