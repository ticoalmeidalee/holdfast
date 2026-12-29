//! Offline warnings for HTTP(S) hosts visible in launch commands and scripts.
use crate::store;
use std::collections::HashSet;
use std::path::PathBuf;

pub fn path() -> PathBuf {
    store::data_dir().join("domains.txt")
}

#[derive(Default)]
pub struct Domains(HashSet<String>);

impl Domains {
    pub fn parse(source: &str) -> Result<Self, String> {
        let mut names = HashSet::new();
        for line in source.lines().map(str::trim).filter(|s| !s.is_empty() && !s.starts_with('#')) {
            if !line.contains('.') || line.len() > 253 || !line.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b)) {
                return Err("invalid domain list".into());
            }
            names.insert(line.to_ascii_lowercase());
        }
        if names.is_empty() {
            return Err("empty domain list".into());
        }
        Ok(Self(names))
    }

    pub fn load() -> Self {
        std::fs::read_to_string(path()).map_err(|e| e.to_string()).and_then(|s| Self::parse(&s)).unwrap_or_else(|e| {
            store::log_event("warning", format!("Web warnings off: {e}"));
            Self::default()
        })
    }

    pub fn find(&self, text: &str) -> Option<&str> {
        if self.0.is_empty() {
            return None;
        }
        for (i, _) in text.match_indices("://") {
            let scheme = &text[..i];
            if !["http", "https"].iter().any(|s| scheme.get(i.saturating_sub(s.len())..).is_some_and(|v| v.eq_ignore_ascii_case(s))) {
                continue;
            }
            let authority = text[i + 3..].split(|c: char| c.is_whitespace() || "/\\?#\"'<>(),;|".contains(c)).next()?;
            let host = authority.rsplit('@').next()?.split(':').next()?.trim_end_matches('.').to_ascii_lowercase();
            let mut candidate = host.as_str();
            loop {
                if let Some(name) = self.0.get(candidate) {
                    return Some(name);
                }
                let Some((_, rest)) = candidate.split_once('.') else { break };
                candidate = rest;
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_url_hosts_only() {
        let list = Domains::parse("# comment\nBad.Example\n").unwrap();
        assert_eq!(list.find("https://safe.test/a 'HTTP://user@Sub.bad.example.:8080/x'"), Some("bad.example"));
        for clean in ["https://notbad.example", "https://bad.example.safe.test", "https://bad.example@safe.test", "bad.example"] {
            assert_eq!(list.find(clean), None);
        }
        assert!(Domains::parse("# empty").is_err());
        assert!(Domains::parse("<html>error</html>").is_err());
    }
}
