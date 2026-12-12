//! A strict parser for the head of an HTTP/1.1 proxy request.
//!
//! The proxy accepts two shapes and nothing else: `CONNECT host:port` and a
//! method with an absolute `http://` URI. Everything is bounded before it is
//! looked at (the head as a whole, the request line, the number of headers,
//! the host) and everything that is forwarded is rebuilt from the parsed
//! parts, so a byte the parser did not understand never reaches a
//! destination. Hosts are DNS names only: an IP literal is refused, because
//! the allowlist names domains and because a literal is how a request points
//! at the pod network.

use std::fmt;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::{Duration, timeout};

/// The longest host name accepted, in bytes: the DNS limit for a name
/// without its trailing dot.
pub const MAX_HOST_BYTES: usize = 253;

/// The most header fields accepted in one request.
pub const MAX_HEADERS: usize = 100;

/// The longest method token accepted.
pub const MAX_METHOD_BYTES: usize = 16;

/// Why a request head was refused. The detail names the rule, never the
/// bytes, so a record of it cannot carry an attacker's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadError {
    /// The head is longer than the limit without ending.
    TooLarge,
    /// The connection ended before the head did.
    Incomplete,
    /// The head did not arrive within the read timeout.
    Timeout,
    /// The transport failed while reading.
    Io,
    /// A byte that is not visible ASCII, space or tab, or a line that is not
    /// ended by CRLF.
    BadCharacter,
    /// The request line does not have three space-separated parts.
    BadRequestLine,
    /// The request line is longer than the limit.
    RequestLineTooLong,
    /// The method is not a token of at most [`MAX_METHOD_BYTES`].
    BadMethod,
    /// The version is not HTTP/1.1 or HTTP/1.0.
    BadVersion,
    /// A header line has no colon, a name that is not a token, or starts
    /// with whitespace (obsolete line folding).
    BadHeader,
    /// More than [`MAX_HEADERS`] headers.
    TooManyHeaders,
    /// The target is neither `host:port` for `CONNECT` nor an absolute
    /// `http://` URI for another method.
    BadTarget,
    /// The target is an `https://` URI; a tunnel must use `CONNECT`.
    HttpsNeedsConnect,
    /// The host is empty, over [`MAX_HOST_BYTES`], not made of DNS
    /// characters, or an IP literal.
    BadHost,
    /// The port is missing, not decimal digits, zero or over 65535.
    BadPort,
    /// `Content-Length` is not a decimal number, or is repeated with another
    /// value.
    BadContentLength,
    /// The request carries `Transfer-Encoding`, which the proxy does not
    /// relay; it answers `411`.
    LengthRequired,
    /// `Content-Length` is over the body limit; it answers `413`.
    BodyTooLarge,
    /// A `CONNECT` request carries a body.
    ConnectWithBody,
    /// A `GET`, `HEAD` or `OPTIONS` request announces a body. The Engine
    /// classes these methods as reads, so a body on one would be data sent
    /// under a read's freshness rules.
    BodyOnReadMethod,
}

impl HeadError {
    /// The HTTP status the proxy answers with.
    #[must_use]
    pub fn status(self) -> u16 {
        match self {
            Self::Timeout => 408,
            Self::LengthRequired => 411,
            Self::BodyTooLarge => 413,
            Self::TooLarge
            | Self::Incomplete
            | Self::Io
            | Self::BadCharacter
            | Self::BadRequestLine
            | Self::RequestLineTooLong
            | Self::BadMethod
            | Self::BadVersion
            | Self::BadHeader
            | Self::TooManyHeaders
            | Self::BadTarget
            | Self::HttpsNeedsConnect
            | Self::BadHost
            | Self::BadPort
            | Self::BadContentLength
            | Self::ConnectWithBody
            | Self::BodyOnReadMethod => 400,
        }
    }

    /// A short name for the record.
    #[must_use]
    pub fn detail(self) -> &'static str {
        match self {
            Self::TooLarge => "head over the limit",
            Self::Incomplete => "connection ended before the head",
            Self::Timeout => "head not received in time",
            Self::Io => "read failed",
            Self::BadCharacter => "character not allowed",
            Self::BadRequestLine => "request line malformed",
            Self::RequestLineTooLong => "request line too long",
            Self::BadMethod => "method not a token",
            Self::BadVersion => "version not HTTP/1.x",
            Self::BadHeader => "header malformed",
            Self::TooManyHeaders => "too many headers",
            Self::BadTarget => "target not CONNECT host:port or absolute http URI",
            Self::HttpsNeedsConnect => "https URI needs CONNECT",
            Self::BadHost => "host not a DNS name",
            Self::BadPort => "port missing or invalid",
            Self::BadContentLength => "content-length invalid",
            Self::LengthRequired => "transfer-encoding not relayed",
            Self::BodyTooLarge => "body over the limit",
            Self::ConnectWithBody => "CONNECT with a body",
            Self::BodyOnReadMethod => "GET, HEAD or OPTIONS with a body",
        }
    }
}

impl fmt::Display for HeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.detail())
    }
}

impl std::error::Error for HeadError {}

/// Limits on the head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadLimits {
    /// The most bytes of head read, request line and headers together.
    pub max_head_bytes: usize,
    /// The longest request line.
    pub max_request_line_bytes: usize,
    /// The largest `Content-Length` a plain request may announce.
    pub max_body_bytes: u64,
    /// How long the whole head may take to arrive.
    pub read_timeout: Duration,
}

impl Default for HeadLimits {
    fn default() -> Self {
        Self {
            max_head_bytes: 16 * 1024,
            max_request_line_bytes: 8 * 1024,
            max_body_bytes: 16 * 1024 * 1024,
            read_timeout: Duration::from_secs(10),
        }
    }
}

/// Where the request goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// `CONNECT host:port`.
    Connect {
        /// The destination name, lowercased.
        host: String,
        /// The destination port.
        port: u16,
    },
    /// A plain request to `http://host[:port]path`.
    Absolute {
        /// The destination name, lowercased.
        host: String,
        /// The destination port, `80` when the URI names none.
        port: u16,
        /// The path and query, starting with `/`.
        path: String,
    },
}

impl Target {
    /// The destination host.
    #[must_use]
    pub fn host(&self) -> &str {
        match self {
            Self::Connect { host, .. } | Self::Absolute { host, .. } => host,
        }
    }

    /// The destination port.
    #[must_use]
    pub fn port(&self) -> u16 {
        match self {
            Self::Connect { port, .. } | Self::Absolute { port, .. } => *port,
        }
    }
}

/// A parsed request head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// The method token.
    pub method: String,
    /// The destination.
    pub target: Target,
    /// Every header, in order, with the name lowercased. Hop-by-hop headers
    /// are still here; [`Head::forwardable_headers`] leaves them out.
    pub headers: Vec<(String, String)>,
    /// The announced body length of a plain request, if any.
    pub content_length: Option<u64>,
}

/// Headers that concern this hop and are never forwarded, by lowercase name.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    // Rebuilt by the proxy from the parsed target and length.
    "host",
    "content-length",
];

impl Head {
    /// The headers a destination may see: everything that is not hop-by-hop,
    /// not named in `Connection`, and not rebuilt by the proxy.
    #[must_use]
    pub fn forwardable_headers(&self) -> Vec<(&str, &str)> {
        let named_in_connection: Vec<String> = self
            .headers
            .iter()
            .filter(|(name, _)| name == "connection")
            .flat_map(|(_, value)| value.split(','))
            .map(|token| token.trim().to_ascii_lowercase())
            .filter(|token| !token.is_empty())
            .collect();
        self.headers
            .iter()
            .filter(|(name, _)| {
                !HOP_BY_HOP.contains(&name.as_str()) && !named_in_connection.contains(name)
            })
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect()
    }
}

/// Reads a head from `stream`: everything up to and including the first
/// empty line. Returns the head and whatever followed it in the same reads,
/// which belongs to the body or the tunnel.
///
/// # Errors
/// [`HeadError::TooLarge`] when `limits.max_head_bytes` arrive without an
/// empty line, [`HeadError::Incomplete`] when the stream ends first,
/// [`HeadError::Timeout`] when `limits.read_timeout` passes first.
pub async fn read_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    limits: &HeadLimits,
) -> Result<(Vec<u8>, Vec<u8>), HeadError> {
    match timeout(
        limits.read_timeout,
        read_head_unbounded_time(stream, limits),
    )
    .await
    {
        Ok(result) => result,
        Err(_elapsed) => Err(HeadError::Timeout),
    }
}

async fn read_head_unbounded_time<S: AsyncRead + Unpin>(
    stream: &mut S,
    limits: &HeadLimits,
) -> Result<(Vec<u8>, Vec<u8>), HeadError> {
    let mut buffer: Vec<u8> = Vec::with_capacity(limits.max_head_bytes.min(4096));
    let mut scanned = 0usize;
    loop {
        if let Some(end) = find_terminator(buffer.get(scanned..).unwrap_or(&[])) {
            let split = scanned.saturating_add(end).saturating_add(4);
            let rest = buffer.split_off(split);
            return Ok((buffer, rest));
        }
        // The terminator can straddle reads; rescan the last three bytes.
        scanned = buffer.len().saturating_sub(3);
        if buffer.len() >= limits.max_head_bytes {
            return Err(HeadError::TooLarge);
        }
        let room = limits.max_head_bytes.saturating_sub(buffer.len()).min(4096);
        let mut chunk = vec![0u8; room];
        let read = stream.read(&mut chunk).await.map_err(|_| HeadError::Io)?;
        if read == 0 {
            return Err(HeadError::Incomplete);
        }
        buffer.extend_from_slice(chunk.get(..read).unwrap_or(&[]));
    }
}

fn find_terminator(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Parses a head that [`read_head`] returned.
///
/// # Errors
/// A [`HeadError`] naming the first rule the head broke.
pub fn parse_head(head: &[u8], limits: &HeadLimits) -> Result<Head, HeadError> {
    let body = head
        .strip_suffix(b"\r\n\r\n")
        .ok_or(HeadError::BadCharacter)?;
    if body
        .iter()
        .any(|&b| !matches!(b, 0x20..=0x7e | b'\t' | b'\r' | b'\n'))
    {
        return Err(HeadError::BadCharacter);
    }
    let text = std::str::from_utf8(body).map_err(|_| HeadError::BadCharacter)?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().ok_or(HeadError::BadRequestLine)?;
    // A bare CR or LF inside a line is a line that was not ended by CRLF.
    if request_line.contains(['\r', '\n']) {
        return Err(HeadError::BadCharacter);
    }
    if request_line.len() > limits.max_request_line_bytes {
        return Err(HeadError::RequestLineTooLong);
    }
    let (method, target, version) = split_request_line(request_line)?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HeadError::BadVersion);
    }
    if method.is_empty() || method.len() > MAX_METHOD_BYTES || !method.bytes().all(is_tchar) {
        return Err(HeadError::BadMethod);
    }

    let mut headers = Vec::new();
    for line in lines {
        if headers.len() >= MAX_HEADERS {
            return Err(HeadError::TooManyHeaders);
        }
        headers.push(parse_header_line(line)?);
    }

    let is_connect = method == "CONNECT";
    let target = if is_connect {
        let (host, port) = split_host_port(target)?;
        let port = port.ok_or(HeadError::BadPort)?;
        Target::Connect {
            host: validate_host(host)?,
            port: parse_port(port)?,
        }
    } else {
        parse_absolute_uri(target)?
    };

    let has_transfer_encoding = headers.iter().any(|(name, _)| name == "transfer-encoding");
    let content_length = content_length(&headers)?;
    if is_connect && (has_transfer_encoding || content_length.is_some_and(|n| n > 0)) {
        return Err(HeadError::ConnectWithBody);
    }
    if !is_connect && has_transfer_encoding {
        return Err(HeadError::LengthRequired);
    }
    // The Engine treats these methods as reads. A read with a body would carry
    // data out under the looser freshness a read is held to, so it is refused.
    if ["GET", "HEAD", "OPTIONS"]
        .iter()
        .any(|read| method.eq_ignore_ascii_case(read))
        && content_length.is_some_and(|n| n > 0)
    {
        return Err(HeadError::BodyOnReadMethod);
    }
    if content_length.is_some_and(|n| n > limits.max_body_bytes) {
        return Err(HeadError::BodyTooLarge);
    }

    Ok(Head {
        method: method.to_owned(),
        target,
        headers,
        content_length,
    })
}

fn split_request_line(line: &str) -> Result<(&str, &str, &str), HeadError> {
    let mut parts = line.split(' ');
    let method = parts.next().ok_or(HeadError::BadRequestLine)?;
    let target = parts.next().ok_or(HeadError::BadRequestLine)?;
    let version = parts.next().ok_or(HeadError::BadRequestLine)?;
    if parts.next().is_some() || target.is_empty() {
        return Err(HeadError::BadRequestLine);
    }
    Ok((method, target, version))
}

fn parse_header_line(line: &str) -> Result<(String, String), HeadError> {
    if line.starts_with(' ') || line.starts_with('\t') || line.contains(['\r', '\n']) {
        return Err(HeadError::BadHeader);
    }
    let (name, value) = line.split_once(':').ok_or(HeadError::BadHeader)?;
    if name.is_empty() || !name.bytes().all(is_tchar) {
        return Err(HeadError::BadHeader);
    }
    Ok((
        name.to_ascii_lowercase(),
        value.trim_matches([' ', '\t']).to_owned(),
    ))
}

fn content_length(headers: &[(String, String)]) -> Result<Option<u64>, HeadError> {
    let mut length: Option<u64> = None;
    for (_, value) in headers.iter().filter(|(name, _)| name == "content-length") {
        if value.is_empty() || value.len() > 19 || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HeadError::BadContentLength);
        }
        let parsed: u64 = value.parse().map_err(|_| HeadError::BadContentLength)?;
        match length {
            Some(previous) if previous != parsed => return Err(HeadError::BadContentLength),
            Some(_) | None => length = Some(parsed),
        }
    }
    Ok(length)
}

/// Splits `host[:port]`. A bracketed IPv6 literal is refused as a host
/// later; here it is split like any other text so the error names the host.
fn split_host_port(authority: &str) -> Result<(&str, Option<&str>), HeadError> {
    if authority.contains('@') {
        return Err(HeadError::BadTarget);
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => Ok((host, Some(port))),
        None => Ok((authority, None)),
    }
}

fn parse_port(port: &str) -> Result<u16, HeadError> {
    if port.is_empty() || port.len() > 5 || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HeadError::BadPort);
    }
    match port.parse::<u16>() {
        Ok(0) | Err(_) => Err(HeadError::BadPort),
        Ok(port) => Ok(port),
    }
}

fn parse_absolute_uri(target: &str) -> Result<Target, HeadError> {
    let scheme_end = target.find("://").ok_or(HeadError::BadTarget)?;
    let scheme = target.get(..scheme_end).ok_or(HeadError::BadTarget)?;
    if scheme.eq_ignore_ascii_case("https") {
        return Err(HeadError::HttpsNeedsConnect);
    }
    if !scheme.eq_ignore_ascii_case("http") {
        return Err(HeadError::BadTarget);
    }
    let after_scheme = target
        .get(scheme_end.saturating_add(3)..)
        .ok_or(HeadError::BadTarget)?;
    if after_scheme.contains('#') {
        return Err(HeadError::BadTarget);
    }
    let authority_end = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
    let authority = after_scheme
        .get(..authority_end)
        .ok_or(HeadError::BadTarget)?;
    let path = after_scheme.get(authority_end..).unwrap_or("");
    let path = if path.is_empty() {
        "/".to_owned()
    } else if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_owned()
    };
    let (host, port) = split_host_port(authority)?;
    let port = match port {
        Some(port) => parse_port(port)?,
        None => 80,
    };
    Ok(Target::Absolute {
        host: validate_host(host)?,
        port,
        path,
    })
}

/// Accepts a DNS name of at most [`MAX_HOST_BYTES`] made of lowercase
/// letters, digits, hyphens and dots, with labels of 1 to 63 characters that
/// do not start or end with a hyphen, and refuses anything that is an IP
/// literal. Letters are lowercased, since DNS is case-insensitive and the
/// allowlist is written in lowercase.
///
/// # Errors
/// [`HeadError::BadHost`] for anything else.
pub fn validate_host(host: &str) -> Result<String, HeadError> {
    if host.is_empty() || host.len() > MAX_HOST_BYTES {
        return Err(HeadError::BadHost);
    }
    if host.parse::<std::net::IpAddr>().is_ok() || host.starts_with('[') {
        return Err(HeadError::BadHost);
    }
    let lowered = host.to_ascii_lowercase();
    let mut all_numeric = true;
    for label in lowered.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(HeadError::BadHost);
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(HeadError::BadHost);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(HeadError::BadHost);
        }
        // A label is numeric to a resolver when it is decimal digits or a
        // `0x` hex literal (`0x7f.1`, `0x7f000001`): `inet_aton` reads both.
        let hex_literal = label
            .strip_prefix("0x")
            .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_hexdigit()));
        if !(label.bytes().all(|b| b.is_ascii_digit()) || hex_literal) {
            all_numeric = false;
        }
    }
    // Every label numeric is a dotted quad or something that resolvers may
    // treat as one (`1.2.3`, `0x7f.1`, `0x7f000001`); none of it is a DNS name.
    if all_numeric {
        return Err(HeadError::BadHost);
    }
    Ok(lowered)
}

/// RFC 9110 `tchar`.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> HeadLimits {
        HeadLimits::default()
    }

    #[test]
    fn connect_parses() {
        let head = parse_head(
            b"CONNECT API.Example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\nProxy-Authorization: Basic xyz\r\n\r\n",
            &limits(),
        )
        .unwrap();
        assert_eq!(head.method, "CONNECT");
        assert_eq!(
            head.target,
            Target::Connect {
                host: "api.example.com".to_owned(),
                port: 443
            }
        );
        assert!(head.forwardable_headers().is_empty());
    }

    #[test]
    fn absolute_uri_parses_and_strips_hop_by_hop() {
        let head = parse_head(
            b"POST http://echo.example.com/path?q=1 HTTP/1.1\r\nHost: echo.example.com\r\nProxy-Authorization: secret\r\nX-Keep: yes\r\nConnection: X-Drop\r\nX-Drop: no\r\nContent-Length: 3\r\n\r\n",
            &limits(),
        )
        .unwrap();
        assert_eq!(
            head.target,
            Target::Absolute {
                host: "echo.example.com".to_owned(),
                port: 80,
                path: "/path?q=1".to_owned()
            }
        );
        assert_eq!(head.content_length, Some(3));
        assert_eq!(head.forwardable_headers(), vec![("x-keep", "yes")]);
    }

    #[test]
    fn absolute_uri_without_path_gets_root() {
        let head = parse_head(b"GET http://a.example:8080 HTTP/1.0\r\n\r\n", &limits()).unwrap();
        assert_eq!(
            head.target,
            Target::Absolute {
                host: "a.example".to_owned(),
                port: 8080,
                path: "/".to_owned()
            }
        );
    }

    #[test]
    fn refusals() {
        let cases: &[(&[u8], HeadError)] = &[
            (b"CONNECT 10.0.0.1:443 HTTP/1.1\r\n\r\n", HeadError::BadHost),
            (b"CONNECT [::1]:443 HTTP/1.1\r\n\r\n", HeadError::BadHost),
            (b"CONNECT 1.2.3:443 HTTP/1.1\r\n\r\n", HeadError::BadHost),
            (
                b"CONNECT api.example.com HTTP/1.1\r\n\r\n",
                HeadError::BadPort,
            ),
            (
                b"CONNECT api.example.com: HTTP/1.1\r\n\r\n",
                HeadError::BadPort,
            ),
            (
                b"CONNECT api.example.com:0 HTTP/1.1\r\n\r\n",
                HeadError::BadPort,
            ),
            (
                b"CONNECT api.example.com:70000 HTTP/1.1\r\n\r\n",
                HeadError::BadPort,
            ),
            (
                b"CONNECT api.example.com:4a3 HTTP/1.1\r\n\r\n",
                HeadError::BadPort,
            ),
            (
                b"CONNECT u@api.example.com:443 HTTP/1.1\r\n\r\n",
                HeadError::BadTarget,
            ),
            (
                b"CONNECT -a.example.com:443 HTTP/1.1\r\n\r\n",
                HeadError::BadHost,
            ),
            (
                b"CONNECT a..example.com:443 HTTP/1.1\r\n\r\n",
                HeadError::BadHost,
            ),
            (
                b"CONNECT a_b.example.com:443 HTTP/1.1\r\n\r\n",
                HeadError::BadHost,
            ),
            (
                b"CONNECT api.example.com:443 HTTP/2.0\r\n\r\n",
                HeadError::BadVersion,
            ),
            (
                b"CONNECT api.example.com:443\r\n\r\n",
                HeadError::BadRequestLine,
            ),
            (
                b"CONNECT  api.example.com:443 HTTP/1.1\r\n\r\n",
                HeadError::BadRequestLine,
            ),
            (
                b"GET /path HTTP/1.1\r\nHost: a.example\r\n\r\n",
                HeadError::BadTarget,
            ),
            (
                b"GET https://a.example/ HTTP/1.1\r\n\r\n",
                HeadError::HttpsNeedsConnect,
            ),
            (
                b"GET ftp://a.example/ HTTP/1.1\r\n\r\n",
                HeadError::BadTarget,
            ),
            (
                b"GET http://a.example/#x HTTP/1.1\r\n\r\n",
                HeadError::BadTarget,
            ),
            (
                b"GET http://a.example/ HTTP/1.1\r\nBad Header\r\n\r\n",
                HeadError::BadHeader,
            ),
            (
                b"GET http://a.example/ HTTP/1.1\r\nX: a\r\n b\r\n\r\n",
                HeadError::BadHeader,
            ),
            (
                b"GET http://a.example/ HTTP/1.1\r\nX:\x01\r\n\r\n",
                HeadError::BadCharacter,
            ),
            (
                b"GET http://a.example/ HTTP/1.1\nX: y\r\n\r\n",
                HeadError::BadCharacter,
            ),
            (
                b"GET http://a.example/ HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
                HeadError::BadContentLength,
            ),
            (
                b"GET http://a.example/ HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
                HeadError::BadContentLength,
            ),
            (
                b"POST http://a.example/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
                HeadError::LengthRequired,
            ),
            (
                b"CONNECT a.example:443 HTTP/1.1\r\nContent-Length: 1\r\n\r\n",
                HeadError::ConnectWithBody,
            ),
            (
                b"GET http://a.example/ HTTP/1.1\r\nContent-Length: 1\r\n\r\n",
                HeadError::BodyOnReadMethod,
            ),
            (
                b"head http://a.example/ HTTP/1.1\r\nContent-Length: 5\r\n\r\n",
                HeadError::BodyOnReadMethod,
            ),
            (
                b"OPTIONS http://a.example/ HTTP/1.1\r\nContent-Length: 2\r\n\r\n",
                HeadError::BodyOnReadMethod,
            ),
            (
                b"G\x7fT http://a.example/ HTTP/1.1\r\n\r\n",
                HeadError::BadCharacter,
            ),
            (
                b"G(T http://a.example/ HTTP/1.1\r\n\r\n",
                HeadError::BadMethod,
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(
                parse_head(input, &limits()),
                Err(*expected),
                "{}",
                String::from_utf8_lossy(input)
            );
        }
    }

    #[test]
    fn numeric_spellings_of_an_address_are_not_dns_names() {
        for host in [
            "0x7f.1",
            "0x7f000001",
            "0X7F.0.0.1",
            "127.1",
            "0x7f.0x0.0x0.0x1",
        ] {
            assert_eq!(validate_host(host), Err(HeadError::BadHost), "{host}");
        }
        // A name that merely contains hex-looking text is still a name.
        for host in ["0x7f.example.com", "a0x7f.com", "0xyz.example"] {
            assert!(validate_host(host).is_ok(), "{host}");
        }
    }

    #[test]
    fn host_length_is_bounded() {
        let long = format!("{}.example.com", "a".repeat(300));
        assert_eq!(validate_host(&long), Err(HeadError::BadHost));
        let label = format!("{}.example.com", "a".repeat(64));
        assert_eq!(validate_host(&label), Err(HeadError::BadHost));
        let ok = format!("{}.example.com", "a".repeat(63));
        assert!(validate_host(&ok).is_ok());
    }

    #[test]
    fn body_limit_is_enforced_at_parse() {
        let mut small = limits();
        small.max_body_bytes = 10;
        assert_eq!(
            parse_head(
                b"POST http://a.example/ HTTP/1.1\r\nContent-Length: 11\r\n\r\n",
                &small
            ),
            Err(HeadError::BodyTooLarge)
        );
    }

    #[test]
    fn too_many_headers() {
        let mut head = b"GET http://a.example/ HTTP/1.1\r\n".to_vec();
        for i in 0..=MAX_HEADERS {
            head.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
        }
        head.extend_from_slice(b"\r\n");
        assert_eq!(parse_head(&head, &limits()), Err(HeadError::TooManyHeaders));
    }

    #[tokio::test]
    async fn read_head_splits_rest_and_bounds_size() {
        let (mut client, mut server) = tokio::io::duplex(1024);
        tokio::io::AsyncWriteExt::write_all(
            &mut client,
            b"CONNECT a.example:443 HTTP/1.1\r\n\r\nearly",
        )
        .await
        .unwrap();
        let (head, rest) = read_head(&mut server, &limits()).await.unwrap();
        assert!(head.ends_with(b"\r\n\r\n"));
        assert_eq!(rest, b"early");

        let (mut client, mut server) = tokio::io::duplex(64 * 1024);
        let big = vec![b'a'; 20 * 1024];
        tokio::io::AsyncWriteExt::write_all(&mut client, &big)
            .await
            .unwrap();
        assert_eq!(
            read_head(&mut server, &limits()).await,
            Err(HeadError::TooLarge)
        );

        let (client, mut server) = tokio::io::duplex(64);
        drop(client);
        assert_eq!(
            read_head(&mut server, &limits()).await,
            Err(HeadError::Incomplete)
        );
    }

    #[tokio::test]
    async fn read_head_times_out() {
        let (_client, mut server) = tokio::io::duplex(64);
        let mut fast = limits();
        fast.read_timeout = Duration::from_millis(20);
        assert_eq!(read_head(&mut server, &fast).await, Err(HeadError::Timeout));
    }
}
