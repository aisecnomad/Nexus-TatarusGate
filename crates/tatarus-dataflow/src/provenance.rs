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

/// What a token is, for provenance.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    /// An identifier, in its one canonical spelling.
    Id(IdentifierKind, String),
    /// A URL that cannot be put in one canonical spelling: userinfo, a host
    /// that is not ASCII after percent-decoding, a malformed IPv4 literal or
    /// port. It could name any host, so it counts as Z3.
    UnparseableUrl,
    /// Not an identifier.
    Other,
}

/// Normalises a candidate identifier and says what it is, or `None` when the
/// token is not an identifier worth indexing.
///
/// URL hosts are put in one canonical spelling, as WHATWG URL host parsing
/// does: percent-decoded, lowercased, one trailing dot removed, and every
/// IPv4 form (`127.1`, `0x7f000001`, `2130706433`, `0177.0.0.1`) written as
/// a dotted quad. A default port is dropped. A URL with a backslash has no
/// canonical spelling.
#[must_use]
pub fn normalize(token: &str) -> Option<(IdentifierKind, String)> {
    match classify(token) {
        Token::Id(kind, n) => Some((kind, n)),
        Token::UnparseableUrl | Token::Other => None,
    }
}

fn classify(token: &str) -> Token {
    let t = token.trim_matches(|c: char| {
        matches!(
            c,
            '"' | '\'' | '(' | ')' | '<' | '>' | ',' | ';' | '[' | ']' | '{' | '}'
        )
    });
    let t = t.trim_end_matches(['.', ':', '!', '?']);
    if t.is_empty() {
        return Token::Other;
    }
    let lower = t.to_ascii_lowercase();
    // WHATWG URL parsing reads `\` as `/` in an `http` or `https` URL, but
    // other clients read `good\@evil` as userinfo and connect to `evil`. A
    // URL with a backslash therefore has no one spelling, and counts as Z3.
    let slashed = lower.replace('\\', "/");
    if let Some((scheme, rest)) = slashed
        .strip_prefix("https://")
        .map(|r| ("https", r))
        .or_else(|| slashed.strip_prefix("http://").map(|r| ("http", r)))
    {
        if lower.contains('\\') {
            return Token::UnparseableUrl;
        }
        return normalize_url(scheme, rest)
            .map_or(Token::UnparseableUrl, |u| Token::Id(IdentifierKind::Url, u));
    }
    Token::from(classify_plain(t, &lower))
}

impl From<Option<(IdentifierKind, String)>> for Token {
    fn from(id: Option<(IdentifierKind, String)>) -> Self {
        id.map_or(Self::Other, |(kind, n)| Self::Id(kind, n))
    }
}

fn classify_plain(t: &str, lower: &str) -> Option<(IdentifierKind, String)> {
    if is_email(t) {
        return Some((IdentifierKind::Email, lower.to_owned()));
    }
    if is_uuid(lower) {
        return Some((IdentifierKind::Uuid, lower.to_owned()));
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
    if is_host(lower) {
        return Some((IdentifierKind::Host, lower.to_owned()));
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

/// The canonical spelling of an `http` or `https` URL, or `None` when it
/// has none. `rest` is the lowercased URL after `scheme://`, with no `\`.
fn normalize_url(scheme: &str, rest: &str) -> Option<String> {
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at_checked(end)?;
    // Userinfo is a classic confusion vector (`https://good@evil/`), and it
    // can carry data out by itself. Such a URL has no canonical form here.
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = split_port(authority)?;
    let host = canonical_host(host)?;
    let default_port = if scheme == "https" { 443 } else { 80 };
    let port = match port {
        Some(p) if p != default_port => format!(":{p}"),
        _ => String::new(),
    };
    let path = if tail.starts_with('/') {
        // WHATWG reads `%2e` as `.`, and stops `..` at the root. Rather than
        // re-implement both, a path that relies on either has no canonical
        // form, so it counts as Z3 instead of silently becoming `/`.
        let path_only = tail.split(['?', '#']).next().unwrap_or(tail);
        if path_only.contains("%2e") {
            return None;
        }
        canonical_path(tail)?
    } else {
        format!("/{tail}")
    };
    Some(format!("{scheme}://{host}{port}{path}"))
}

/// Splits `host[:port]`. An empty port means none; a port that is not a
/// number up to 65535 has no canonical form.
fn split_port(authority: &str) -> Option<(&str, Option<u16>)> {
    // An IPv6 literal carries colons inside its brackets.
    let split_at = match authority.rfind(']') {
        Some(close) => authority
            .get(close..)?
            .find(':')
            .map(|i| close.saturating_add(i)),
        None => authority.rfind(':'),
    };
    let Some(colon) = split_at else {
        return Some((authority, None));
    };
    let host = authority.get(..colon)?;
    let digits = authority.get(colon.saturating_add(1)..)?;
    if digits.is_empty() {
        return Some((host, None));
    }
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let trimmed = digits.trim_start_matches('0');
    let port = if trimmed.is_empty() {
        0
    } else {
        trimmed.parse::<u16>().ok()?
    };
    Some((host, Some(port)))
}

/// One canonical spelling of a URL host, or `None` when there is none:
/// percent-decoded, ASCII only, one trailing dot removed, and an IPv4
/// literal in any WHATWG form written as a dotted quad. A host that ends in
/// a number but is not a valid IPv4 address has no canonical form, as in
/// WHATWG URL parsing.
fn canonical_host(host: &str) -> Option<String> {
    if let Some(inner) = host.strip_prefix('[') {
        // IPv6: one spelling per address (RFC 5952, via the standard
        // library). An IPv4-mapped address reaches the IPv4 host on a
        // dual-stack client, so it is written as that host.
        let address: std::net::Ipv6Addr = inner.strip_suffix(']')?.parse().ok()?;
        return Some(
            address
                .to_ipv4_mapped()
                .map_or_else(|| format!("[{address}]"), |v4| v4.to_string()),
        );
    }
    let decoded = percent_decode(host)?;
    let lower = decoded.to_ascii_lowercase();
    let host = lower.strip_suffix('.').unwrap_or(&lower);
    if host.is_empty()
        || host.split('.').any(str::is_empty)
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return None;
    }
    let last = host.rsplit('.').next().unwrap_or(host);
    let ends_in_number = !last.is_empty()
        && (last.bytes().all(|b| b.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit())));
    if ends_in_number {
        return ipv4(host).map(|a| {
            let [o1, o2, o3, o4] = a.to_be_bytes();
            format!("{o1}.{o2}.{o3}.{o4}")
        });
    }
    Some(host.to_owned())
}

/// Percent-decodes, refusing a malformed escape and any non-ASCII result.
fn percent_decode(s: &str) -> Option<String> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hi = char::from(bytes.next()?).to_digit(16)?;
            let lo = char::from(bytes.next()?).to_digit(16)?;
            out.push(u8::try_from(hi.checked_mul(16)?.checked_add(lo)?).ok()?);
        } else {
            out.push(b);
        }
    }
    if !out.is_ascii() {
        return None;
    }
    String::from_utf8(out).ok()
}

/// WHATWG IPv4 parsing: 1 to 4 parts, each decimal, `0x` hex or
/// leading-zero octal; every part but the last at most 255, and the last
/// filling the remaining bytes.
fn ipv4(host: &str) -> Option<u32> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut numbers = Vec::with_capacity(parts.len());
    for part in &parts {
        numbers.push(ipv4_number(part)?);
    }
    let (last, init) = numbers.split_last()?;
    let mut address: u64 = 0;
    for (i, n) in init.iter().enumerate() {
        if *n > 255 {
            return None;
        }
        let shift = 8_u32.checked_mul(3_u32.checked_sub(u32::try_from(i).ok()?)?)?;
        address = address.checked_add(n.checked_shl(shift)?)?;
    }
    let remaining = 5_u32.checked_sub(u32::try_from(numbers.len()).ok()?)?;
    if *last >= 256_u64.checked_pow(remaining)? {
        return None;
    }
    u32::try_from(address.checked_add(*last)?).ok()
}

fn ipv4_number(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    let (digits, radix) = if let Some(h) = part.strip_prefix("0x") {
        (h, 16)
    } else if part.len() > 1 && part.starts_with('0') {
        (part.get(1..)?, 8)
    } else {
        (part, 10)
    };
    if digits.is_empty() {
        // `0x` alone is zero in WHATWG.
        return (radix == 16).then_some(0);
    }
    // Over 2^32 is invalid anyway; bound the parse.
    if digits.len() > 12 {
        return None;
    }
    u64::from_str_radix(digits, radix).ok()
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

/// Characters other than whitespace that end a token.
fn is_delimiter(c: char) -> bool {
    matches!(
        c,
        ',' | ';' | '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']' | '{' | '}'
    )
}

/// Splits text into candidate tokens.
fn tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| c.is_whitespace() || is_delimiter(c))
        .filter(|t| !t.is_empty())
}

/// Whether an IBAN passes its check digits (ISO 13616, MOD 97-10).
fn iban_check_digits_hold(iban: &str) -> bool {
    let (Some(head), Some(tail)) = (iban.get(..4), iban.get(4..)) else {
        return false;
    };
    let mut rest = 0_u32;
    for c in tail.chars().chain(head.chars()) {
        let Some(v) = c.to_digit(36) else {
            return false;
        };
        let shift = if v < 10 { 10 } else { 100 };
        rest = rest.saturating_mul(shift).saturating_add(v) % 97;
    }
    rest == 1
}

/// Identifiers printed as groups of words: an IBAN in its print form
/// (`GB82 WEST 1234 5698 7654 32`) or an account or card number
/// (`4111 1111 1111 1111`). A value passed whole as an argument already
/// loses its spaces in [`normalize`]; this finds the same value in text,
/// where [`tokens`] would split it. An IBAN run must pass its check
/// digits, so neither a prefix of it nor the IBAN with the next word
/// glued on is taken. An account number is a whole run of digit groups.
/// A run never crosses a delimiter other than whitespace or a word that
/// ends a sentence.
fn grouped(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for segment in text.split(is_delimiter) {
        let words: Vec<(&str, bool)> = segment
            .split_whitespace()
            .map(|w| {
                let t = w.trim_end_matches(['.', ':', '!', '?']);
                (t, t.len() < w.len())
            })
            .collect();
        let digits = |w: &str| !w.is_empty() && w.bytes().all(|b| b.is_ascii_digit());
        for (i, &(first, ended)) in words.iter().enumerate() {
            let starts_digits = digits(first)
                && !i
                    .checked_sub(1)
                    .and_then(|p| words.get(p))
                    .is_some_and(|&(w, e)| digits(w) && !e);
            let starts_iban = first.len() >= 4
                && first.bytes().take(2).all(|b| b.is_ascii_alphabetic())
                && first.bytes().skip(2).take(2).all(|b| b.is_ascii_digit())
                && first.bytes().all(|b| b.is_ascii_alphanumeric());
            if ended || !(starts_digits || starts_iban) {
                continue;
            }
            let mut run = first.to_owned();
            let mut groups = 1_usize;
            for &(next, ends) in words.iter().skip(i.saturating_add(1)) {
                let fits = if starts_digits {
                    digits(next)
                } else {
                    !next.is_empty() && next.bytes().all(|b| b.is_ascii_alphanumeric())
                };
                if !fits || run.len().saturating_add(next.len()) > 34 {
                    break;
                }
                run.push_str(next);
                groups = groups.saturating_add(1);
                if !starts_digits
                    && let Some((IdentifierKind::Iban, n)) = normalize(&run)
                    && iban_check_digits_hold(&n)
                {
                    out.push(n);
                }
                if ends {
                    break;
                }
            }
            if starts_digits
                && groups > 1
                && let Some((IdentifierKind::AccountNumber, n)) = normalize(&run)
            {
                out.push(n);
            }
        }
    }
    out
}

/// Every identifier in `text`, in its canonical spelling: each token that
/// is one, and each group of words that prints one.
fn identifiers(text: &str) -> impl Iterator<Item = String> {
    tokens(text)
        .filter_map(normalize)
        .map(|(_, n)| n)
        .chain(grouped(text))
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
    ///
    /// Until [`ProvenanceIndex::load_tenant_z3`] has read the tenant's list
    /// of Zone 3 values, the list counts as unreadable, so every identifier
    /// counts as listed (specification: "If the list cannot be read, every
    /// argument counts as listed"). An index nobody loaded is never read as
    /// an empty list.
    #[must_use]
    pub fn new(hasher: KeyedHasher) -> Self {
        Self {
            hasher,
            seen: HashMap::new(),
            excluded: BTreeSet::new(),
            tenant_z3: BTreeSet::new(),
            tenant_list_readable: false,
        }
    }

    fn key(&self, normalised: &str) -> [u8; 32] {
        self.hasher.tag(normalised.as_bytes())
    }

    /// Marks literals that appear in a tool description or the system prompt:
    /// they never gain Z1/Z2 from a match.
    pub fn exclude_literals(&mut self, text: &str) {
        for n in identifiers(text) {
            let k = self.key(&n);
            self.excluded.insert(k);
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
        for n in identifiers(text) {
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

    /// Keyed hashes of the identifiers in `written` whose zone in this tree
    /// is Zone 3, for the tenant's list (specification, *It follows a value
    /// into a record*). Call it only for a write by a tainted tree. There a
    /// value the tree did not find in more trusted content takes the tree's
    /// least trusted zone, Zone 3, so it is listed whether it was read from
    /// Zone 3 content or retyped, assembled or remembered by the model. A
    /// value too short or too common to gain standing from a match is left
    /// off, as the specification says. Listing ignores the tenant's list
    /// itself: a listed value is already on it, and an unreadable list must
    /// not put every value a tree writes on it.
    #[must_use]
    pub fn z3_values_in(&self, written: &str) -> BTreeSet<[u8; 32]> {
        identifiers(written)
            .filter(|n| is_distinctive(n))
            .map(|n| self.key(&n))
            .filter(|k| {
                !matches!(self.seen.get(k), Some(z) if *z < Zone::Z3 && !self.excluded.contains(k))
            })
            .collect()
    }

    /// The zone of one argument value.
    ///
    /// `tree_fallback` is the zone for values not found: the least trusted
    /// zone the tree has taken in, which the caller sets to Z3 for
    /// `single_user` and `shared_mutable` workloads.
    #[must_use]
    pub fn arg_zone(&self, value: &str, tree_fallback: Zone) -> Zone {
        let n = match classify(value) {
            Token::Id(_, n) => n,
            // It could name any host, so it cannot be shown to be trusted.
            Token::UnparseableUrl => return Zone::Z3,
            Token::Other => return tree_fallback,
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
