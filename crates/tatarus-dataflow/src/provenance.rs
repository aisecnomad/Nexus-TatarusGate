//! Argument provenance (spec: *Inspection*, argument provenance).
//!
//! For each argument of a call, the Engine reports the most trusted zone in
//! which it found that exact value among the content the tree has read
//! (`context.arg_zones`). A zone restricts and never grants: policy may hold a
//! call because the payee came from an email (Z3), but no rule may allow a
//! call because a value came from Z2.
//!
//! Only identifier-like values are indexed (emails, URLs, UUIDs, account,
//! IBAN and card numbers, invoice numbers, paths, host names), as keyed
//! hashes, at most 2,000 per tree. To avoid trust by coincidence, values
//! shorter than 8 characters, low-entropy values, and literals that appear in
//! a tool description or the system prompt never gain Z1/Z2 from a match.

use std::collections::{BTreeSet, HashMap};

use tatarus_crypto::KeyedHasher;

use crate::zone::Zone;

/// Most identifiers indexed per tree; later values stay unmatched.
pub const MAX_INDEXED_PER_TREE: usize = 2_000;

/// Shortest value that can gain trust from a match.
pub const MIN_TRUSTED_LEN: usize = 8;

/// Kinds of identifiers the index recognises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentifierKind {
    /// `local@domain.tld`
    Email,
    /// `http://` or `https://` URL
    Url,
    /// 8-4-4-4-12 hex UUID
    Uuid,
    /// IBAN (two letters, two check digits, alphanumerics)
    Iban,
    /// 12–19 digit account or card number (separators removed)
    AccountNumber,
    /// Letters and digits with at least one of each (invoice numbers, ids)
    Reference,
    /// Absolute path
    Path,
    /// Dotted host name
    Host,
}

/// Normalises a candidate identifier and says what it is, or `None` when the
/// token is not an identifier worth indexing.
#[must_use]
pub fn normalize(token: &str) -> Option<(IdentifierKind, String)> {
    let t = token.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '(' | ')' | '<' | '>' | ',' | ';' | '[' | ']' | '{' | '}'
        )
    });
    let t = t.trim_end_matches(['.', ':', '!', '?']);
    if t.is_empty() {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    if let Some(rest) = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
    {
        return normalize_url(&lower, rest).map(|u| (IdentifierKind::Url, u));
    }
    if is_email(t) {
        return Some((IdentifierKind::Email, lower));
    }
    if is_uuid(&lower) {
        return Some((IdentifierKind::Uuid, lower));
    }
    let compact: String = t
        .chars()
        .filter(|c| !matches!(c, ' ' | '-' | '.'))
        .collect();
    if is_iban(&compact) {
        return Some((IdentifierKind::Iban, compact.to_ascii_uppercase()));
    }
    if (12..=19).contains(&compact.len()) && compact.bytes().all(|b| b.is_ascii_digit()) {
        return Some((IdentifierKind::AccountNumber, compact));
    }
    if t.starts_with('/') && t.len() > 1 {
        return canonical_path(t).map(|p| (IdentifierKind::Path, p));
    }
    if is_host(&lower) {
        return Some((IdentifierKind::Host, lower));
    }
    let has_alpha = t.bytes().any(|b| b.is_ascii_alphabetic());
    let has_digit = t.bytes().any(|b| b.is_ascii_digit());
    if has_alpha
        && has_digit
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Some((IdentifierKind::Reference, t.to_ascii_uppercase()));
    }
    None
}

fn normalize_url(lower: &str, rest: &str) -> Option<String> {
    let scheme = if lower.starts_with("https://") {
        "https"
    } else {
        "http"
    };
    let (authority, path) = rest.split_once('/').map_or((rest, ""), |(a, p)| (a, p));
    if authority.is_empty() || authority.contains('@') {
        return None; // userinfo is a classic confusion vector; never index it
    }
    let default_port = if scheme == "https" { ":443" } else { ":80" };
    let host = authority.strip_suffix(default_port).unwrap_or(authority);
    let path = canonical_path(&format!("/{path}")).unwrap_or_else(|| "/".to_owned());
    Some(format!("{scheme}://{host}{path}"))
}

/// Resolves `.` and `..` segments and collapses repeated slashes. A path that
/// climbs above its root is refused.
fn canonical_path(path: &str) -> Option<String> {
    let (path, query) = path
        .split_once(['?', '#'])
        .map_or((path, None), |(p, q)| (p, Some(q)));
    let mut out: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                out.pop()?;
            }
            s => out.push(s),
        }
    }
    let mut s = format!("/{}", out.join("/"));
    if let Some(q) = query {
        s.push('?');
        s.push_str(q);
    }
    Some(s)
}

fn is_email(t: &str) -> bool {
    let Some((local, domain)) = t.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.contains('@') && is_host(&domain.to_ascii_lowercase())
}

fn is_host(t: &str) -> bool {
    let labels: Vec<&str> = t.split('.').collect();
    labels.len() >= 2
        && labels
            .iter()
            .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        && labels
            .last()
            .is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
}

fn is_uuid(t: &str) -> bool {
    let groups: Vec<&str> = t.split('-').collect();
    groups.len() == 5
        && groups.iter().map(|g| g.len()).eq([8, 4, 4, 4, 12])
        && groups
            .iter()
            .all(|g| g.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_iban(t: &str) -> bool {
    let b = t.as_bytes();
    (15..=34).contains(&b.len())
        && b.get(..2)
            .is_some_and(|p| p.iter().all(u8::is_ascii_alphabetic))
        && b.get(2..4)
            .is_some_and(|p| p.iter().all(u8::is_ascii_digit))
        && b.iter().all(u8::is_ascii_alphanumeric)
}

/// Shannon entropy in bits per character.
#[must_use]
pub fn entropy_bits_per_char(s: &str) -> f64 {
    let mut counts: HashMap<char, u32> = HashMap::new();
    let mut total = 0_u32;
    for c in s.chars() {
        *counts.entry(c).or_default() = counts.get(&c).copied().unwrap_or(0).saturating_add(1);
        total = total.saturating_add(1);
    }
    if total == 0 {
        return 0.0;
    }
    let n = f64::from(total);
    counts
        .values()
        .map(|&k| f64::from(k) / n)
        .map(|p| -p * p.log2())
        .sum()
}

/// Whether a normalised value is distinctive enough to gain trust by match.
#[must_use]
pub fn is_distinctive(normalised: &str) -> bool {
    normalised.chars().count() >= MIN_TRUSTED_LEN && entropy_bits_per_char(normalised) >= 2.5
}

/// Splits text into candidate tokens.
fn tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                ',' | ';' | '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}'
            )
    })
    .filter(|t| !t.is_empty())
}

/// Per-tree index of identifiers seen in content, by zone.
#[derive(Debug)]
pub struct ProvenanceIndex {
    hasher: KeyedHasher,
    seen: HashMap<[u8; 32], Zone>,
    excluded: BTreeSet<[u8; 32]>,
    tenant_z3: BTreeSet<[u8; 32]>,
    tenant_list_readable: bool,
}

impl ProvenanceIndex {
    /// A new index keyed with the tenant's argument-index key.
    #[must_use]
    pub fn new(hasher: KeyedHasher) -> Self {
        Self {
            hasher,
            seen: HashMap::new(),
            excluded: BTreeSet::new(),
            tenant_z3: BTreeSet::new(),
            tenant_list_readable: true,
        }
    }

    fn key(&self, normalised: &str) -> [u8; 32] {
        self.hasher.tag(normalised.as_bytes())
    }

    /// Marks literals that appear in a tool description or the system prompt:
    /// they never gain Z1/Z2 from a match.
    pub fn exclude_literals(&mut self, text: &str) {
        for token in tokens(text) {
            if let Some((_, n)) = normalize(token) {
                let k = self.key(&n);
                self.excluded.insert(k);
            }
        }
    }

    /// Loads the tenant's Z3-value list (keyed hashes of identifiers a tainted
    /// tree once wrote into records). `None` means the list is unreadable:
    /// then every argument counts as listed.
    pub fn load_tenant_z3(&mut self, hashes: Option<impl IntoIterator<Item = [u8; 32]>>) {
        match hashes {
            Some(h) => {
                self.tenant_z3 = h.into_iter().collect();
                self.tenant_list_readable = true;
            }
            None => self.tenant_list_readable = false,
        }
    }

    /// Indexes the identifiers in content the tree read in `zone`. Keeps the
    /// most trusted zone per value; stops adding new values at the cap.
    pub fn index(&mut self, text: &str, zone: Zone) {
        for token in tokens(text) {
            let Some((_, n)) = normalize(token) else {
                continue;
            };
            let k = self.key(&n);
            if let Some(existing) = self.seen.get_mut(&k) {
                *existing = (*existing).min(zone);
            } else if self.seen.len() < MAX_INDEXED_PER_TREE {
                self.seen.insert(k, zone);
            }
        }
    }

    /// Keyed hash of a value as it would be recorded in the tenant Z3 list.
    #[must_use]
    pub fn listing_hash(&self, value: &str) -> Option<[u8; 32]> {
        normalize(value).map(|(_, n)| self.key(&n))
    }

    /// The zone of one argument value.
    ///
    /// `tree_fallback` is the zone for values not found: the least trusted
    /// zone the tree has taken in, which the caller sets to Z3 for
    /// `single_user` and `shared_mutable` workloads.
    #[must_use]
    pub fn arg_zone(&self, value: &str, tree_fallback: Zone) -> Zone {
        let Some((_, n)) = normalize(value) else {
            return tree_fallback;
        };
        let k = self.key(&n);
        if !self.tenant_list_readable || self.tenant_z3.contains(&k) {
            return Zone::Z3;
        }
        match self.seen.get(&k) {
            Some(zone) if *zone == Zone::Z3 => Zone::Z3,
            Some(zone) if is_distinctive(&n) && !self.excluded.contains(&k) => *zone,
            _ => tree_fallback,
        }
    }

    /// Number of indexed values.
    #[must_use]
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether nothing is indexed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}
