//! Shared Windows and Apple indicators. No OS integration or network access.
use std::collections::HashSet;

pub type Hash = [u8; 32];

/// Harmless content that Holdfast treats as malware, for checking that protection works.
pub fn test_file_content() -> String {
    ["HOLDFAST", "HARMLESS", "TEST"].join("-")
}

/// Every standalone 64-digit hex token is a SHA-256, so plain lists and CSV exports both work.
pub fn parse_hashes(text: &str) -> HashSet<Hash> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|t| std::array::from_fn(|i| u8::from_str_radix(&t[i * 2..i * 2 + 2], 16).unwrap()))
        .collect()
}

#[derive(Default)]
pub struct Domains(HashSet<String>);

impl Domains {
    pub fn parse(source: &str) -> Result<Self, String> {
        let mut names = HashSet::new();
        for line in source
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.starts_with('#'))
        {
            if !line.contains('.')
                || line.len() > 253
                || !line
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
            {
                return Err("invalid domain list".into());
            }
            names.insert(line.to_ascii_lowercase());
        }
        if names.is_empty() {
            return Err("empty domain list".into());
        }
        Ok(Self(names))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_blocked(&self, host: &str) -> Option<&str> {
        if self.0.is_empty() {
            return None;
        }
        let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            return None;
        }
        let mut candidate = normalized.as_str();
        loop {
            if let Some(name) = self.0.get(candidate) {
                return Some(name);
            }
            let Some((_, rest)) = candidate.split_once('.') else {
                break;
            };
            candidate = rest;
        }
        None
    }

    pub fn find(&self, text: &str) -> Option<&str> {
        if self.0.is_empty() {
            return None;
        }
        for (i, _) in text.match_indices("://") {
            let scheme = &text[..i];
            if !["http", "https"].iter().any(|s| {
                scheme
                    .get(i.saturating_sub(s.len())..)
                    .is_some_and(|v| v.eq_ignore_ascii_case(s))
            }) {
                continue;
            }
            let authority = text[i + 3..]
                .split(|c: char| c.is_whitespace() || "/\\?#\"'<>(),;|".contains(c))
                .next()?;
            let host = authority.rsplit('@').next()?.split(':').next()?;
            if let Some(hit) = self.is_blocked(host) {
                return Some(hit);
            }
        }
        None
    }
}

mod portable;
pub use portable::hf_check;
