//! Windows Firewall COM via inbox Windows PowerShell. Paths never enter script source.
use crate::{service, store, win};
use sha2::{Digest, Sha256};
use std::{io, path::Path};

const PREFIX: &str = "Holdfast block ";

fn rule_name(path: &Path) -> String {
    let hash = Sha256::digest(path.to_string_lossy().to_lowercase().as_bytes());
    format!("{PREFIX}{}", store::hex(&hash))
}

const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$rules = (New-Object -ComObject HNetCfg.FwPolicy2).Rules
if ($env:HF_ACTION -eq 'clear') {
    $names = @($rules | Where-Object { $_.Name.StartsWith($env:HF_PREFIX) -and $_.Grouping -eq 'Holdfast' } | ForEach-Object Name)
    foreach ($name in $names) { $rules.Remove($name) }
    exit 0
}
foreach ($dir in 1,2) {
    $name = $env:HF_NAME + '-' + $dir
    $existing = @($rules | Where-Object { $_.Name -eq $name })
    if ($env:HF_ACTION -eq 'remove') {
        foreach ($item in $existing) { $rules.Remove($name) }
    } elseif (!$existing.Count) {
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
"#;

fn change(action: &str, path: &Path) -> io::Result<()> {
    if !service::is_admin() {
        return Err(io::Error::other("administrator rights required"));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firewall_lifecycle_with_fake_rules() {
        // Replace both COM constructors. No real firewall objects are created.
        let fake = SCRIPT.replace("(New-Object -ComObject HNetCfg.FwPolicy2).Rules", "$collection")
            .replace("New-Object -ComObject HNetCfg.FWRule", "@{}")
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
}
