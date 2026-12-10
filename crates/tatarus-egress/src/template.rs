//! Operation templates: a credential enters only the request the decision
//! covered (`SBX-055..060`).
//!
//! A call handle limits where a credential can go. For a high-impact tool
//! that is not enough: a server that holds a valid handle for an approved
//! payment of 10 to account X could send a payment of 1,000 to account Y to
//! the same origin, and the credential would be injected (`SBX-054`). The
//! Registry entry of such a tool therefore carries an [`OperationTemplate`]:
//! the method, the host, the path pattern and where each approved argument
//! appears in the outbound request. [`TemplateSet::decide`] is the check the
//! egress enforcement point makes before it injects a credential.
//!
//! # The three rules
//!
//! 1. **The request must be the one the decision covered** (`SBX-056`). A
//!    handle minted for a templated tool gets a credential only for a request
//!    that matches that tool's template with the decided values, in every
//!    position the template names.
//! 2. **Once per handle** (`SBX-057`). A matching request spends one use of
//!    its handle. A handle has one use unless the template sets `max_uses`
//!    higher.
//! 3. **A template reserves its operation** (`SBX-058`, `SBX-060`). A request
//!    with the method, host and path of any template gets no credential
//!    unless its handle was minted for that template's tool, and the refusal
//!    carries a [`ReservationFinding`] against the server that sent it
//!    (`SBX-059`).
//!
//! # How a request is matched
//!
//! The server in the sandbox writes the outbound request, and a hostile
//! server writes it to be read one way here and another way by the backend.
//! Three choices close that off.
//!
//! - **One spelling.** The path and the query are not parsed and compared.
//!   They are written out from the template and the decided values, and the
//!   request's own path and query must equal that text byte for byte. A
//!   second encoding of the same value, a doubled slash, a dot segment, a
//!   repeated or reordered query parameter and an extra one are all simply
//!   different text.
//! - **One reading of the body.** A JSON body is read by `tatarus-canon`,
//!   the reading the decision itself was made on: no duplicate member names,
//!   no byte order mark, nothing after the value, numbers compared by value.
//!   Unless the template says otherwise the body must hold the listed
//!   members and nothing else.
//! - **What is checked is what is sent.** A match returns a
//!   [`MatchedRequest`]: the method, the target, the headers the template
//!   lists and the body in canonical form. The egress point sends that, not
//!   the bytes the server wrote. A header the template does not list is not
//!   in it.
//!
//! The reservation has to hold against a request that is *not* written
//! honestly, so it errs the other way.
//!
//! - **Every method.** A template reserves its path for every method, its
//!   own and any other, unless it frees one by name (`unreserved_methods`).
//!   Backends route a `PUT` to the handler of a `PATCH` and a `HEAD` to that
//!   of a `GET`, and some do not look at the method at all.
//! - **Loose segments.** A literal segment is compared ignoring ASCII case,
//!   and it also matches the same text followed by `.` and anything, which
//!   frameworks route as a format suffix (`payments.json`). A segment that
//!   holds a percent-escape matches any segment. A trailing slash is
//!   ignored.
//! - **Any prefix.** A template with a literal segment also reserves a
//!   longer path that ends in its segments (`/index.php/v1/...`), which
//!   front controllers and prefix-stripping proxies route the same way. A
//!   template with no literal segment would then reserve every path at the
//!   origin, so it reserves paths of its own length only.
//! - **No second reading.** Towards an origin that has a template, a request
//!   that some backend would read as another path or another method gets no
//!   credential, whichever tool its handle names: an empty segment, a
//!   segment of dots and spaces however it is written, a raw `;` or `\`, an
//!   escape of `/`, `\`, `%`, `;`, `?`, `#` or a control character, and a
//!   header that overrides the method or the path, with its name spelled
//!   with `-` or with `_`.
//!
//! # What a template cannot see
//!
//! - A backend that lets a request choose its operation by other means. The
//!   common method-override and path-override headers are refused. An
//!   override field in a query or a body (`_method`), and any alias of a
//!   path this module does not list (a backend that maps characters after
//!   decoding, for one), are not known here, and the reviewer of the entry
//!   must rule them out.
//! - Anything the template lists as free: a free header's value, and the
//!   unlisted members of a body whose template allows them. Under
//!   `unlisted: allow` a member whose name differs from a listed one only in
//!   letter case is refused, because readers that fold case (Go's, .NET's)
//!   bind it in the listed member's place; a backend that matches names
//!   more loosely than that is for the reviewer to rule out.
//! - A backend that maps characters after decoding, by Unicode
//!   normalisation or a Windows best-fit code page (which reads U+FF0F as
//!   `/` and U+FF06 as `&`). It reads such a character in a decided value as
//!   the separator it maps to. The decision approved that exact value, so
//!   showing it plainly is the approval display's work, and ruling out such
//!   a backend is the reviewer's.
//! - A request that is not matched and not reserved. For that request this
//!   module answers [`TemplateDecision::NotTemplated`] and the egress point
//!   forwards what the server wrote, so framing it (one request, one body,
//!   no second request hidden behind a length the backend reads another
//!   way) stays the work of the egress point's HTTP layer.
//! - Whether the decided values it is given are the ones the decision
//!   covered, and whether the handle is genuine, unrevoked and bound to the
//!   sending pod. The caller verifies the handle and loads the decision
//!   before it calls [`TemplateSet::decide`].
//!
//! # Limits of this form
//!
//! - An argument is a top-level member of the tool call's arguments. In a
//!   body it is compared whole, whatever its type. In a path, a query or a
//!   header it must be a string, a number or a boolean.
//! - A value placed in a path is not made of dots and spaces alone (which
//!   covers empty, `.` and `..`), and holds no `/`, `\`, `%`, `;`, `?`, `#`
//!   or control character. Such a value belongs in the body.
//! - A literal segment of a path pattern is written one way: with an escape
//!   only for a byte that may not appear as it is.
//! - Every argument the decision covered must have a position, and every
//!   position must have a decided value. A tool with optional arguments
//!   needs them placed and sent, or it is not matched.
//! - A body is empty or JSON.
//!
//! # Where the specification leaves a choice
//!
//! - `SBX-Q10`: `max_uses` is 1 when unset and at most
//!   [`MAX_USES_CEILING`]; every use is matched against the same decided
//!   values; uses are counted in one [`HandleUses`] table. A table refuses
//!   every handle that could have been used before it started
//!   ([`TemplateRefusal::UsesUnknown`]), so a restart does not forget a
//!   spent handle. Two egress replicas that do not share one table each
//!   count on their own, so each handle must be routed to one replica by its
//!   identifier, or a handle is honoured up to `max_uses` times on each.
//!   The vault releases a credential once for each call handle (`CCA-005`):
//!   an egress point that asks the vault for every request can honour a
//!   `max_uses` above one only if it keeps the released credential for the
//!   handle's life.
//! - `SBX-Q11`: "any template" is every template in the [`TemplateSet`]
//!   whose host is the request's. Whoever builds the set decides its scope,
//!   and a set built across servers lets one server's template reserve
//!   paths another server's tools use, and raise findings against that
//!   server. The finding names the server that sent the request. Two
//!   templates may share an operation, as `SBX-060` needs for a preview
//!   tool, but [`TemplateSet::new`] refuses a template whose own requests
//!   could be an operation another template reserves, unless it names that
//!   tool in `shares_operation_with`.
//!
//! # What the caller must do
//!
//! - Call [`OperationTemplate::check_covers`] with the tool's arguments
//!   before the Registry accepts the entry. Nothing in this module does.
//! - Refuse a template that lists the header its credential is injected
//!   under ([`OperationTemplate::lists_header`]).
//! - Put [`OperationTemplate::digest`] in every handle minted for a
//!   templated tool, and pass it in [`PresentedHandle::template`]. A handle
//!   minted under a template is then refused where that template is not the
//!   one loaded, instead of being treated as a handle with no template.
//! - Give every handle a signed identifier that names that handle alone,
//!   with one expiry, across every tenant the table serves.
//! - Record every refusal that carries a [`ReservationFinding`] against the
//!   server that sent the request: [`TemplateRefusal::Reserved`], and
//!   [`TemplateRefusal::NotCanonical`] when it carries one. A finding's
//!   method, path and handle identifier are text the server wrote, cut to a
//!   bound but otherwise as sent: escape them wherever they are shown, and
//!   limit how many findings one server can raise.
//! - Keep one [`HandleUses`] for each egress point, started when the egress
//!   point starts, and never copy it. Give it a clock that does not jump
//!   ahead: one `now` far in the future makes every handle expired until the
//!   real clock catches up.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, Object, Value, to_canonical_bytes, to_canonical_string};
use tatarus_core::{Sha256Digest, SpiffeId, ToolName, UnixMillis, limits};
use tatarus_crypto::sha256;
use thiserror::Error;

use crate::origin::PinnedOrigin;

/// The most uses a template may give one handle (`SBX-Q10` names no bound;
/// this one is the crate's).
pub const MAX_USES_CEILING: u32 = 32;

/// The most templates one [`TemplateSet`] holds.
pub const MAX_TEMPLATES: usize = 4_096;

/// The most segments in a path, in a template and in a request.
pub const MAX_PATH_SEGMENTS: usize = 32;

/// The most query parameters, headers or body members one template lists.
pub const MAX_BINDINGS: usize = 64;

/// The longest name, literal or decided value in a path, a query or a
/// header, in bytes before encoding.
pub const MAX_TEXT_LEN: usize = 1_024;

/// The longest request target, in bytes.
pub const MAX_TARGET_LEN: usize = 8_192;

/// The longest value of a free header, in bytes.
pub const MAX_FREE_HEADER_LEN: usize = 8_192;

/// The longest handle identifier, in bytes.
pub const MAX_HANDLE_ID_LEN: usize = 256;

/// The longest method, in bytes.
const MAX_METHOD_LEN: usize = 16;

/// The domain of [`OperationTemplate::digest`], so that the bytes it hashes
/// cannot be read as the input of another digest.
const DIGEST_DOMAIN: &[u8] = b"tatarus-egress operation template v1\n";

/// The most handles one [`HandleUses`] table counts at a time.
pub const MAX_TRACKED_HANDLES: usize = 65_536;

/// The longest remaining life a handle may claim when it is spent: the mint
/// bound of every token plus the clock-skew allowance. The table holds a
/// spent handle until it expires, so a handle that claimed longer would hold
/// its place that long.
pub const MAX_HANDLE_LIFE: Duration =
    limits::delegation::TOKEN_MAX_TTL.saturating_add(limits::freshness::MAX_CLOCK_SKEW);

/// Headers that ask a backend to treat the request as another method.
const METHOD_OVERRIDE_HEADERS: [&str; 3] = [
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

/// Headers that ask a backend to route the request to another path.
const PATH_OVERRIDE_HEADERS: [&str; 2] = ["x-original-url", "x-rewrite-url"];

/// Headers a template may not list: the egress point writes them itself, or
/// they carry a credential, or they change the method or the path.
const OWNED_HEADERS: [&str; 21] = [
    "authorization",
    "connection",
    "content-encoding",
    "content-length",
    "content-type",
    "cookie",
    "expect",
    "host",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "x-http-method",
    "x-http-method-override",
    "x-method-override",
    "x-original-url",
    "x-rewrite-url",
];

/// The method of a templated operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    /// `GET`.
    Get,
    /// `POST`.
    Post,
    /// `PUT`.
    Put,
    /// `PATCH`.
    Patch,
    /// `DELETE`.
    Delete,
}

impl Method {
    /// The method as it is written in a request.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

/// What a JSON body may hold besides the members the template lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unlisted {
    /// Nothing: the body is exactly the listed members.
    #[default]
    Refuse,
    /// Anything: only the listed members are compared. The egress point then
    /// does not see what else the server sends.
    Allow,
}

/// A named position in a query or a header: a decided argument or a fixed
/// value, never both.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BindingSpec {
    /// The query parameter or header name.
    pub name: String,
    /// The argument whose decided value appears here.
    #[serde(default)]
    pub argument: Option<String>,
    /// The fixed value that appears here: a string, a number or a boolean.
    #[serde(default)]
    pub literal: Option<Value>,
}

/// A position in a JSON body.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberSpec {
    /// A JSON Pointer (RFC 6901) through object members. The empty pointer
    /// is the whole body.
    pub at: String,
    /// The argument whose decided value appears here.
    #[serde(default)]
    pub argument: Option<String>,
    /// The fixed value that appears here. Any JSON value but `null`.
    #[serde(default)]
    pub literal: Option<Value>,
}

/// The body of a templated request.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum BodySpec {
    /// No body.
    #[default]
    Empty,
    /// A JSON body.
    Json {
        /// Where each argument and each fixed value appears.
        members: Vec<MemberSpec>,
        /// What else the body may hold.
        #[serde(default)]
        unlisted: Unlisted,
    },
}

/// An operation template as a Registry entry writes it.
///
/// This is the unchecked form. [`OperationTemplate`] is built from it and
/// refuses one that is not well formed; reading an `OperationTemplate` with
/// serde goes through the same checks.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateSpec {
    /// The tool the template belongs to.
    pub tool: ToolName,
    /// The method.
    pub method: Method,
    /// The host, as the pinned origin `https://host[:port]`.
    pub host: PinnedOrigin,
    /// The path pattern: segments separated by `/`, where `{name}` stands
    /// for the decided value of the argument `name`.
    pub path: String,
    /// The query parameters, in the order the server writes them.
    #[serde(default)]
    pub query: Vec<BindingSpec>,
    /// Headers whose value is checked.
    #[serde(default)]
    pub headers: Vec<BindingSpec>,
    /// Headers passed through unchecked when the server sends them.
    #[serde(default)]
    pub free_headers: Vec<String>,
    /// The body.
    #[serde(default)]
    pub body: BodySpec,
    /// How many times one handle is honoured. One when unset.
    #[serde(default)]
    pub max_uses: Option<u32>,
    /// Methods the template does not reserve (`SBX-058`). It reserves its
    /// path for every method but these. The reviewer of the entry frees a
    /// method the backend routes to another, harmless operation, such as the
    /// `GET` that lists payments beside the `POST` that makes one.
    #[serde(default)]
    pub unreserved_methods: Vec<Method>,
    /// The tools whose reserved operations this template's own requests may
    /// also be (`SBX-060`). [`TemplateSet::new`] refuses a template whose
    /// requests could be another template's reserved operation unless it
    /// names that tool here.
    #[serde(default)]
    pub shares_operation_with: Vec<ToolName>,
}

/// Why a template was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TemplateError {
    /// The path pattern is not `/`-separated segments every backend cuts
    /// the same way.
    #[error("the path pattern is not a plain path of at most {MAX_PATH_SEGMENTS} segments")]
    Path,
    /// An argument name is not 1 to 64 of `A-Z a-z 0-9 _ . -`.
    #[error("an argument name is not 1 to 64 characters of A-Z a-z 0-9 _ . -")]
    ArgumentName,
    /// A query parameter or header name is not valid.
    #[error("a query parameter or header name is empty, too long or has a character it may not")]
    Name,
    /// A position names both an argument and a literal, or neither.
    #[error("a position must name exactly one of an argument and a literal")]
    Binding,
    /// A literal does not fit its position.
    #[error("a literal does not fit its position")]
    Literal,
    /// A header the egress point writes itself, one that carries a
    /// credential, or one that changes the method.
    #[error("a listed header is one the egress point owns or one that changes the method")]
    OwnedHeader,
    /// A header is listed twice.
    #[error("a header is listed twice")]
    DuplicateHeader,
    /// A body pointer is not a JSON Pointer, or two of them overlap.
    #[error("a body pointer is not a JSON Pointer through object members, or two pointers overlap")]
    Pointer,
    /// The template lists more than [`MAX_BINDINGS`] of something.
    #[error("the template lists more than {MAX_BINDINGS} query parameters, headers or members")]
    TooLarge,
    /// `max_uses` is zero or above [`MAX_USES_CEILING`].
    #[error("max_uses must be between 1 and {MAX_USES_CEILING}")]
    MaxUses,
    /// `unreserved_methods` names the template's own method, or a method
    /// twice.
    #[error("unreserved_methods names the template's own method or a method twice")]
    UnreservedMethod,
    /// `shares_operation_with` names the template's own tool or a tool
    /// twice, or more than [`MAX_BINDINGS`] tools.
    #[error(
        "shares_operation_with names the template's own tool, a tool twice, or more than \
         {MAX_BINDINGS} tools"
    )]
    SharedTool,
}

/// Why a template does not fit its tool.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CoverError {
    /// The tool has an argument the template gives no position
    /// (`SBX-055`): the server could send any value for it.
    #[error("the argument {0:?} has no position in the template")]
    Unplaced(String),
    /// The template places an argument the tool does not have, so it could
    /// never match.
    #[error("the template places {0:?}, which is not an argument of the tool")]
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Literal(String),
    Argument(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TextBound {
    Literal(String),
    Argument(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ValueBound {
    Literal(Value),
    Argument(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Body {
    Empty,
    Json {
        members: Vec<(Vec<String>, ValueBound)>,
        unlisted: Unlisted,
    },
}

/// A checked operation template (`SBX-055`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "TemplateSpec")]
pub struct OperationTemplate {
    tool: ToolName,
    method: Method,
    origin: PinnedOrigin,
    segments: Vec<Segment>,
    trailing_slash: bool,
    /// Query names are stored encoded.
    query: Vec<(String, TextBound)>,
    /// Header names are stored in lower case.
    headers: Vec<(String, TextBound)>,
    free_headers: Vec<String>,
    body: Body,
    max_uses: u32,
    /// Methods the template does not reserve. Never its own.
    unreserved_methods: BTreeSet<Method>,
    /// Tools whose reservations this template's own requests may fall in.
    shares_operation_with: BTreeSet<ToolName>,
    /// See [`OperationTemplate::digest`].
    digest: Sha256Digest,
}

impl TryFrom<TemplateSpec> for OperationTemplate {
    type Error = TemplateError;

    fn try_from(spec: TemplateSpec) -> Result<Self, Self::Error> {
        Self::new(spec)
    }
}

impl OperationTemplate {
    /// Checks a template.
    ///
    /// # Errors
    /// Returns the [`TemplateError`] for the first rule the template breaks.
    pub fn new(spec: TemplateSpec) -> Result<Self, TemplateError> {
        let (segments, trailing_slash) = parse_pattern(&spec.path)?;
        if spec.query.len() > MAX_BINDINGS
            || spec.headers.len().saturating_add(spec.free_headers.len()) > MAX_BINDINGS
        {
            return Err(TemplateError::TooLarge);
        }

        let mut query = Vec::with_capacity(spec.query.len());
        for binding in spec.query {
            if binding.name.is_empty() || !fits_query(&binding.name) {
                return Err(TemplateError::Name);
            }
            let bound = text_bound(binding.argument, binding.literal, fits_query)?;
            query.push((encoded(&binding.name), bound));
        }

        let mut seen = BTreeSet::new();
        let mut header_name = |name: &str| {
            let name = name.to_ascii_lowercase();
            if !is_header_name(&name) {
                return Err(TemplateError::Name);
            }
            if OWNED_HEADERS.contains(&name.as_str()) {
                return Err(TemplateError::OwnedHeader);
            }
            if !seen.insert(name.clone()) {
                return Err(TemplateError::DuplicateHeader);
            }
            Ok(name)
        };
        let mut headers = Vec::with_capacity(spec.headers.len());
        for binding in spec.headers {
            let name = header_name(&binding.name)?;
            let bound = text_bound(binding.argument, binding.literal, fits_header)?;
            headers.push((name, bound));
        }
        let mut free_headers = Vec::with_capacity(spec.free_headers.len());
        for name in &spec.free_headers {
            free_headers.push(header_name(name)?);
        }

        let body = match spec.body {
            BodySpec::Empty => Body::Empty,
            BodySpec::Json { members, unlisted } => Body::Json {
                members: body_members(members, unlisted)?,
                unlisted,
            },
        };

        let max_uses = spec.max_uses.unwrap_or(1);
        if max_uses == 0 || max_uses > MAX_USES_CEILING {
            return Err(TemplateError::MaxUses);
        }

        let mut unreserved_methods = BTreeSet::new();
        for method in spec.unreserved_methods {
            if method == spec.method || !unreserved_methods.insert(method) {
                return Err(TemplateError::UnreservedMethod);
            }
        }
        if spec.shares_operation_with.len() > MAX_BINDINGS {
            return Err(TemplateError::SharedTool);
        }
        let mut shares_operation_with = BTreeSet::new();
        for tool in spec.shares_operation_with {
            if tool == spec.tool || !shares_operation_with.insert(tool) {
                return Err(TemplateError::SharedTool);
            }
        }

        let mut template = Self {
            tool: spec.tool,
            method: spec.method,
            origin: spec.host,
            segments,
            trailing_slash,
            query,
            headers,
            free_headers,
            body,
            max_uses,
            unreserved_methods,
            shares_operation_with,
            digest: Sha256Digest::from_bytes([0; 32]),
        };
        template.digest = template.compute_digest();
        Ok(template)
    }

    /// A digest of everything the template enforces, for the Token Service
    /// to put in a handle it mints for the tool, so that the handle is
    /// honoured only where this template is the one loaded (see
    /// [`PresentedHandle::template`]). Two templates that enforce the same
    /// thing have the same digest, however their entries spell it.
    #[must_use]
    pub const fn digest(&self) -> Sha256Digest {
        self.digest
    }

    /// The methods other than its own that the template does not reserve.
    #[must_use]
    pub fn unreserved_methods(&self) -> Vec<Method> {
        self.unreserved_methods.iter().copied().collect()
    }

    /// The tools whose reserved operations this template's requests may also
    /// be.
    #[must_use]
    pub fn shares_operation_with(&self) -> Vec<&ToolName> {
        self.shares_operation_with.iter().collect()
    }

    /// SHA-256 over the domain and every enforced part, each part written
    /// with its length first so that no two templates write the same bytes.
    fn compute_digest(&self) -> Sha256Digest {
        let mut input = DigestInput(DIGEST_DOMAIN.to_vec());
        input.text(self.tool.as_str());
        input.text(self.method.as_str());
        input.text(&self.origin.canonical_string());
        input.count(self.segments.len());
        for segment in &self.segments {
            match segment {
                Segment::Literal(literal) => input.pair("literal", literal),
                Segment::Argument(name) => input.pair("argument", name),
            }
        }
        input.text(if self.trailing_slash { "/" } else { "" });
        for list in [&self.query, &self.headers] {
            input.count(list.len());
            for (name, bound) in list {
                input.text(name);
                match bound {
                    TextBound::Literal(text) => input.pair("literal", text),
                    TextBound::Argument(argument) => input.pair("argument", argument),
                }
            }
        }
        input.count(self.free_headers.len());
        for name in &self.free_headers {
            input.text(name);
        }
        match &self.body {
            Body::Empty => input.text("empty"),
            Body::Json { members, unlisted } => {
                input.text("json");
                input.text(match unlisted {
                    Unlisted::Refuse => "refuse",
                    Unlisted::Allow => "allow",
                });
                input.count(members.len());
                for (tokens, bound) in members {
                    input.count(tokens.len());
                    for token in tokens {
                        input.text(token);
                    }
                    match bound {
                        ValueBound::Literal(value) => {
                            input.text("literal");
                            input.bytes(&to_canonical_bytes(value));
                        }
                        ValueBound::Argument(argument) => input.pair("argument", argument),
                    }
                }
            }
        }
        input.bytes(&self.max_uses.to_be_bytes());
        input.count(self.unreserved_methods.len());
        for method in &self.unreserved_methods {
            input.text(method.as_str());
        }
        input.count(self.shares_operation_with.len());
        for tool in &self.shares_operation_with {
            input.text(tool.as_str());
        }
        sha256(&input.0)
    }

    /// The tool the template belongs to.
    #[must_use]
    pub const fn tool(&self) -> &ToolName {
        &self.tool
    }

    /// The method.
    #[must_use]
    pub const fn method(&self) -> Method {
        self.method
    }

    /// The host, as a pinned origin.
    #[must_use]
    pub const fn origin(&self) -> &PinnedOrigin {
        &self.origin
    }

    /// How many times one handle is honoured (`SBX-057`).
    #[must_use]
    pub const fn max_uses(&self) -> u32 {
        self.max_uses
    }

    /// Whether the template lists `name` as a checked or a free header. The
    /// header a credential is injected under must not be one of them, or the
    /// server could send a value of its own beside the credential: the
    /// caller refuses such a template, since this module does not know which
    /// header the credential takes.
    #[must_use]
    pub fn lists_header(&self, name: &str) -> bool {
        let name = name.to_ascii_lowercase();
        self.headers.iter().any(|(listed, _)| *listed == name) || self.free_headers.contains(&name)
    }

    /// The arguments the template gives a position.
    #[must_use]
    pub fn arguments(&self) -> BTreeSet<&str> {
        let in_path = self.segments.iter().filter_map(|segment| match segment {
            Segment::Argument(name) => Some(name.as_str()),
            Segment::Literal(_) => None,
        });
        let in_text = self
            .query
            .iter()
            .chain(&self.headers)
            .filter_map(|(_, bound)| match bound {
                TextBound::Argument(name) => Some(name.as_str()),
                TextBound::Literal(_) => None,
            });
        let in_body = match &self.body {
            Body::Empty => None,
            Body::Json { members, .. } => Some(members),
        }
        .into_iter()
        .flatten()
        .filter_map(|(_, bound)| match bound {
            ValueBound::Argument(name) => Some(name.as_str()),
            ValueBound::Literal(_) => None,
        });
        in_path.chain(in_text).chain(in_body).collect()
    }

    /// Checks the template against the arguments of its tool, for the
    /// Registry to call before it accepts the entry (`SBX-055`). Nothing in
    /// this module calls it: at decision time an argument the template does
    /// not place is refused ([`Mismatch::ArgumentNotPlaced`]), so a missed
    /// call fails closed, at the first request rather than at publication.
    ///
    /// # Errors
    /// Returns [`CoverError::Unplaced`] for an argument of the tool with no
    /// position, and [`CoverError::Unknown`] for a position that names no
    /// argument of the tool.
    pub fn check_covers<'a>(
        &self,
        tool_arguments: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), CoverError> {
        let placed = self.arguments();
        let of_tool: BTreeSet<&str> = tool_arguments.into_iter().collect();
        if let Some(unplaced) = of_tool.difference(&placed).next() {
            return Err(CoverError::Unplaced((*unplaced).to_owned()));
        }
        if let Some(unknown) = placed.difference(&of_tool).next() {
            return Err(CoverError::Unknown((*unknown).to_owned()));
        }
        Ok(())
    }

    /// Whether a request with this method and these path segments is the
    /// operation the template reserves. Deliberately loose: see the module
    /// documentation.
    fn reserves(&self, method: &str, path: &PathParts<'_>) -> bool {
        !self
            .unreserved_methods
            .iter()
            .any(|freed| freed.as_str() == method)
            && self
                .window(path.segments.len())
                .and_then(|start| path.segments.get(start..))
                .is_some_and(|sent| {
                    self.segments
                        .iter()
                        .zip(sent)
                        .all(|(pattern, (sent, escaped))| match pattern {
                            Segment::Argument(_) => true,
                            Segment::Literal(literal) => {
                                *escaped || literal_reserves(literal, sent)
                            }
                        })
                })
    }

    /// Where the template's segments lie in a path of `len` segments: over
    /// the whole of a path of its own length, or over the end of a longer
    /// one when the template has a literal segment to anchor them.
    fn window(&self, len: usize) -> Option<usize> {
        let start = len.checked_sub(self.segments.len())?;
        let anchored = self
            .segments
            .iter()
            .any(|segment| matches!(segment, Segment::Literal(_)));
        (start == 0 || anchored).then_some(start)
    }

    /// Whether some request this template matches is an operation `other`
    /// reserves. Every value an argument segment can take is assumed, so the
    /// answer is yes whenever [`Self::reserves`] could say yes for one of
    /// this template's requests.
    fn may_reach(&self, other: &Self) -> bool {
        self.origin == other.origin
            && !other.unreserved_methods.contains(&self.method)
            && other
                .window(self.segments.len())
                .and_then(|start| self.segments.get(start..))
                .is_some_and(|mine| {
                    other
                        .segments
                        .iter()
                        .zip(mine)
                        .all(|(theirs, mine)| match (theirs, mine) {
                            (Segment::Literal(theirs), Segment::Literal(mine)) => {
                                mine.contains('%') || literal_reserves(theirs, mine)
                            }
                            (Segment::Argument(_), _) | (_, Segment::Argument(_)) => true,
                        })
                })
    }

    /// The request to send if `request` is the one the decision covered.
    fn matches(
        &self,
        request: &OutboundRequest<'_>,
        parts: &RequestParts<'_>,
        decided: &DecidedArguments,
    ) -> Result<ToSend, Mismatch> {
        if *request.origin != self.origin {
            return Err(Mismatch::Origin);
        }
        if request.method != self.method.as_str() {
            return Err(Mismatch::Method);
        }
        let placed = self.arguments();
        if placed.iter().any(|name| !decided.0.contains_key(*name)) {
            return Err(Mismatch::ArgumentNotDecided);
        }
        if decided.0.keys().any(|name| !placed.contains(name.as_str())) {
            return Err(Mismatch::ArgumentNotPlaced);
        }

        let mut target = String::new();
        for segment in &self.segments {
            target.push('/');
            match segment {
                Segment::Literal(literal) => target.push_str(literal),
                Segment::Argument(name) => {
                    let text = decided.text(name, fits_path)?;
                    encode_into(&text, &mut target);
                }
            }
        }
        if self.segments.is_empty() || self.trailing_slash {
            target.push('/');
        }
        if target != parts.path {
            return Err(Mismatch::Path);
        }

        let mut query = String::new();
        for (name, bound) in &self.query {
            if !query.is_empty() {
                query.push('&');
            }
            query.push_str(name);
            query.push('=');
            match bound {
                TextBound::Literal(text) => encode_into(text, &mut query),
                TextBound::Argument(name) => {
                    encode_into(&decided.text(name, fits_query)?, &mut query);
                }
            }
        }
        match parts.query {
            None if self.query.is_empty() => {}
            Some(sent) if !self.query.is_empty() && sent == query => {
                target.push('?');
                target.push_str(&query);
            }
            None | Some(_) => return Err(Mismatch::Query),
        }

        let mut headers = Vec::new();
        let (body, is_json) = self.body_to_send(request, decided)?;
        if is_json {
            headers.push(("content-type".to_owned(), b"application/json".to_vec()));
        }
        for (name, bound) in &self.headers {
            let expected = match bound {
                TextBound::Literal(text) => text.clone(),
                TextBound::Argument(argument) => decided.text(argument, fits_header)?,
            };
            match only_value(request, name) {
                Ok(Some(sent)) if sent == expected.as_bytes() => {
                    headers.push((name.clone(), expected.into_bytes()));
                }
                Ok(_) | Err(Repeated) => return Err(Mismatch::Header),
            }
        }
        for name in &self.free_headers {
            match only_value(request, name) {
                Ok(None) => {}
                Ok(Some(sent)) if is_free_header_value(sent) => {
                    headers.push((name.clone(), sent.to_vec()));
                }
                Ok(Some(_)) | Err(Repeated) => return Err(Mismatch::Header),
            }
        }
        Ok(ToSend {
            target,
            headers,
            body,
        })
    }

    /// The body to send, and whether it is JSON.
    fn body_to_send(
        &self,
        request: &OutboundRequest<'_>,
        decided: &DecidedArguments,
    ) -> Result<(Vec<u8>, bool), Mismatch> {
        let (members, unlisted) = match &self.body {
            Body::Empty if request.body.is_empty() => return Ok((Vec::new(), false)),
            Body::Empty => return Err(Mismatch::BodyNotEmpty),
            Body::Json { members, unlisted } => (members, *unlisted),
        };
        match only_value(request, "content-type") {
            Ok(Some(sent)) if is_json_content_type(sent) => {}
            Ok(_) | Err(Repeated) => return Err(Mismatch::ContentType),
        }
        let sent = tatarus_canon::parse(request.body, &Limits::DEFAULT)
            .map_err(|_| Mismatch::BodyNotJson)?;
        let value_of = |bound: &ValueBound| match bound {
            ValueBound::Literal(value) => Ok(value.clone()),
            ValueBound::Argument(name) => decided
                .0
                .get(name)
                .cloned()
                .ok_or(Mismatch::ArgumentNotDecided),
        };
        match unlisted {
            Unlisted::Refuse => {
                let mut expected = Value::Object(Object::new());
                for (tokens, bound) in members {
                    let value = value_of(bound)?;
                    let Some((last, parents)) = tokens.split_last() else {
                        expected = value;
                        continue;
                    };
                    let mut at = &mut expected;
                    for token in parents {
                        let object = at.as_object_mut().ok_or(Mismatch::BodyValue)?;
                        if !object.contains_key(token) {
                            object
                                .insert(token.clone(), Value::Object(Object::new()))
                                .map_err(|_| Mismatch::BodyValue)?;
                        }
                        at = object.get_mut(token).ok_or(Mismatch::BodyValue)?;
                    }
                    at.as_object_mut()
                        .ok_or(Mismatch::BodyValue)?
                        .insert(last.clone(), value)
                        .map_err(|_| Mismatch::BodyValue)?;
                }
                if sent != expected {
                    return Err(Mismatch::BodyValue);
                }
            }
            Unlisted::Allow => {
                for (tokens, bound) in members {
                    let mut found = Some(&sent);
                    for token in tokens {
                        let object = found.and_then(Value::as_object);
                        if object.is_some_and(|object| {
                            object.iter().any(|(name, _)| folds_onto(name, token))
                        }) {
                            return Err(Mismatch::BodyNameFolded);
                        }
                        found = object.and_then(|object| object.get(token));
                    }
                    if found != Some(&value_of(bound)?) {
                        return Err(Mismatch::BodyValue);
                    }
                }
            }
        }
        Ok((to_canonical_bytes(&sent), true))
    }
}

/// The values the decision covered: the arguments of the tool call, by name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DecidedArguments(BTreeMap<String, Value>);

impl DecidedArguments {
    /// The arguments object of the tool call the decision was made on.
    #[must_use]
    pub fn from_object(arguments: &Object) -> Self {
        Self(
            arguments
                .iter()
                .map(|(name, value)| (name.to_owned(), value.clone()))
                .collect(),
        )
    }

    /// The decided value of `name` as the text of a path, query or header
    /// position.
    fn text(&self, name: &str, fits: fn(&str) -> bool) -> Result<String, Mismatch> {
        let value = self.0.get(name).ok_or(Mismatch::ArgumentNotDecided)?;
        text_of(value)
            .filter(|text| fits(text))
            .ok_or(Mismatch::ArgumentDoesNotFit)
    }
}

impl FromIterator<(String, Value)> for DecidedArguments {
    fn from_iter<I: IntoIterator<Item = (String, Value)>>(arguments: I) -> Self {
        Self(arguments.into_iter().collect())
    }
}

/// An outbound request from a sandboxed server, as the egress point read it.
///
/// Its `Debug` shows the path, the header names and the lengths of the
/// query and the body, not their contents, which may hold a credential (a
/// signed URL's signature, for one) or personal data.
#[derive(Clone, Copy)]
pub struct OutboundRequest<'a> {
    /// The pod that sent it.
    pub sender: &'a SpiffeId,
    /// The origin it is addressed to.
    pub origin: &'a PinnedOrigin,
    /// The method, as written.
    pub method: &'a str,
    /// The request target, as written: the path and, after `?`, the query.
    pub target: &'a str,
    /// The headers, each name with its value as the HTTP layer read it,
    /// one entry for each header line. No HTTP/2 pseudo-header: the method
    /// and the target have their own fields.
    pub headers: &'a [(&'a str, &'a [u8])],
    /// The whole body, with any transfer coding removed.
    pub body: &'a [u8],
}

impl fmt::Debug for OutboundRequest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundRequest")
            .field("sender", self.sender)
            .field("origin", self.origin)
            .field("method", &self.method)
            .field("path", &path_of(self.target))
            .field("query_len", &query_len(self.target))
            .field("header_names", &header_names(self.headers))
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// A call handle the egress point has already verified: its signature, its
/// origin, its binding to the sending pod, and that it is not revoked.
#[derive(Debug, Clone, Copy)]
pub struct PresentedHandle<'a> {
    /// The handle's identifier, not the handle itself.
    pub id: &'a str,
    /// The tool the handle was minted for (`SBX-046`).
    pub tool: &'a ToolName,
    /// When the handle expires.
    pub expires_at: UnixMillis,
    /// The digest of the template the handle was minted under
    /// ([`OperationTemplate::digest`]), when its tool had one. Such a handle
    /// is honoured only where that template is the one loaded for the tool,
    /// and refused ([`TemplateRefusal::TemplateChanged`]) where another one
    /// or none is.
    pub template: Option<Sha256Digest>,
}

/// The request to send upstream with the credential.
///
/// Its `Debug` shows the path, the header names and the lengths of the
/// query and the body, not their contents.
#[derive(Clone, PartialEq, Eq)]
pub struct MatchedRequest {
    /// The tool whose template it matched.
    pub tool: ToolName,
    /// The method.
    pub method: Method,
    /// The origin.
    pub origin: PinnedOrigin,
    /// The request target, written from the template and the decided values.
    pub target: String,
    /// The headers the template lists, and `content-type` for a JSON body.
    /// The egress point adds its own and the credential.
    pub headers: Vec<(String, Vec<u8>)>,
    /// The body: empty, or the JSON the server sent in canonical form.
    pub body: Vec<u8>,
    /// Which use of the handle this is, counted from 1.
    pub use_number: u32,
}

impl fmt::Debug for MatchedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headers: Vec<(&str, &[u8])> = self
            .headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_slice()))
            .collect();
        f.debug_struct("MatchedRequest")
            .field("tool", &self.tool)
            .field("method", &self.method)
            .field("origin", &self.origin)
            .field("path", &path_of(&self.target))
            .field("query_len", &query_len(&self.target))
            .field("header_names", &header_names(&headers))
            .field("body_len", &self.body.len())
            .field("use_number", &self.use_number)
            .finish()
    }
}

/// The names of `headers`, for a `Debug` that leaves their values out.
fn header_names<'a>(headers: &[(&'a str, &[u8])]) -> Vec<&'a str> {
    headers.iter().map(|(name, _)| *name).collect()
}

/// The path of a request target: the part before any `?`.
fn path_of(target: &str) -> &str {
    target.split_once('?').map_or(target, |(path, _)| path)
}

/// The length of a request target's query, for a `Debug` that leaves the
/// query out: `None` when there is no `?`.
fn query_len(target: &str) -> Option<usize> {
    target.split_once('?').map(|(_, query)| query.len())
}

/// Why a request is not in a form every backend reads the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum NotCanonical {
    /// The method is not 1 to 16 upper-case ASCII letters.
    #[error("the method is not upper-case ASCII letters")]
    Method,
    /// The target is longer than [`MAX_TARGET_LEN`].
    #[error("the request target is longer than {MAX_TARGET_LEN} bytes")]
    TargetTooLong,
    /// The target is not a path every backend cuts the same way, with an
    /// optional query of visible ASCII.
    #[error("the request target is not a path every backend reads the same way")]
    Target,
    /// A header name is not a token.
    #[error("a header name is not a token")]
    HeaderName,
    /// A header asks the backend to treat the request as another method.
    #[error("a header asks the backend to treat the request as another method")]
    MethodOverrideHeader,
    /// A header asks the backend to route the request to another path.
    #[error("a header asks the backend to route the request to another path")]
    PathOverrideHeader,
}

/// Where a request differs from its tool's template.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Mismatch {
    /// It is addressed to another origin.
    #[error("the request is addressed to another origin")]
    Origin,
    /// The method differs.
    #[error("the method differs")]
    Method,
    /// The path is not the template's path with the decided values.
    #[error("the path is not the template's path with the decided values")]
    Path,
    /// The query is not the template's query with the decided values.
    #[error("the query is not the template's query with the decided values")]
    Query,
    /// A checked header is missing, repeated or has another value, or a free
    /// header is repeated or not plain text.
    #[error("a listed header is missing, repeated or has another value")]
    Header,
    /// A JSON body is not declared as `application/json`.
    #[error("the body is not declared as application/json")]
    ContentType,
    /// The template has no body and the request has one.
    #[error("the request has a body and the template has none")]
    BodyNotEmpty,
    /// The body is not JSON in the one reading the product accepts.
    #[error("the body is not JSON this product reads")]
    BodyNotJson,
    /// The body is not the template's body with the decided values.
    #[error("the body is not the template's body with the decided values")]
    BodyValue,
    /// Under `unlisted: allow`, the body holds a member whose name differs
    /// from a listed one only in letter case, which a backend that folds case
    /// may bind in the listed member's place.
    #[error("the body holds a member whose name differs from a listed one only in case")]
    BodyNameFolded,
    /// The template places an argument the decision did not cover.
    #[error("the template places an argument the decision did not cover")]
    ArgumentNotDecided,
    /// The decision covered an argument the template gives no position.
    #[error("the decision covered an argument the template gives no position")]
    ArgumentNotPlaced,
    /// A decided value cannot appear in the position the template gives it.
    #[error("a decided value cannot appear in the position the template gives it")]
    ArgumentDoesNotFit,
}

/// A refused attempt on a reserved operation (`SBX-059`): a finding against
/// the Registry entry of the server that sent the request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservationFinding {
    /// The server that sent the request.
    pub server: SpiffeId,
    /// When it was refused.
    pub at: UnixMillis,
    /// The method of the request.
    pub method: String,
    /// The origin of the request.
    pub origin: PinnedOrigin,
    /// The path of the request, without its query.
    pub path: String,
    /// The tools whose templates the request matched. For a request that
    /// backends read in different ways, every tool other than the handle's
    /// with a template at the origin: the request could be aimed at any of
    /// their operations.
    pub templates: Vec<ToolName>,
    /// The identifier of the handle that was presented, if one was.
    pub presented_handle: Option<String>,
    /// The tool that handle was minted for.
    pub presented_tool: Option<ToolName>,
}

/// Why no credential is injected.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TemplateRefusal {
    /// The request is one that backends read in different ways, towards an
    /// origin where that matters.
    #[error("the request is not in canonical form: {why}")]
    NotCanonical {
        /// How it could be read in different ways.
        why: NotCanonical,
        /// A finding against the server that sent it (`SBX-059`), when the
        /// origin has a template of a tool other than the handle's, so that
        /// the request could be aimed at that tool's operation.
        finding: Option<Box<ReservationFinding>>,
    },
    /// The request is an operation a template reserves for another tool
    /// (`SBX-058`).
    #[error("the request is an operation reserved for another tool")]
    Reserved(Box<ReservationFinding>),
    /// The request is not the one the decision covered (`SBX-056`).
    #[error("the request does not match its tool's template: {0}")]
    Mismatch(Mismatch),
    /// The handle has been honoured as often as its template allows
    /// (`SBX-057`).
    #[error("the handle has been used {max_uses} time(s), which is all its template allows")]
    UsesSpent {
        /// The template's `max_uses`.
        max_uses: u32,
    },
    /// The handle has expired.
    #[error("the handle has expired")]
    HandleExpired,
    /// The handle claims more than [`MAX_HANDLE_LIFE`] of remaining life.
    #[error("the handle claims a longer life than any handle is minted with")]
    HandleLifeTooLong,
    /// The handle's identifier is empty or longer than
    /// [`MAX_HANDLE_ID_LEN`].
    #[error("the handle identifier is empty or too long")]
    HandleId,
    /// The table of spent handles is full of handles that have not expired.
    /// Retry when one has.
    #[error("the table of spent handles is full")]
    UseTableFull,
    /// The handle's tool has a template and no decided values were given.
    #[error("no decided values were given for a templated tool")]
    NoDecidedArguments,
    /// The handle was minted under a template that is not the one loaded for
    /// its tool, or none is loaded.
    #[error("the handle was minted under a template this egress point does not hold")]
    TemplateChanged,
    /// The handle could have been used before the table of spent handles
    /// started counting, as before a restart. A handle minted once the table
    /// has started is honoured.
    #[error("the handle may have been used before this egress point started counting uses")]
    UsesUnknown,
}

/// What the templates say about one outbound request.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use = "a refusal means no credential may be injected"]
pub enum TemplateDecision {
    /// No template bears on the request. The ordinary rules for a handle
    /// decide, and nothing has been spent.
    NotTemplated,
    /// Inject the credential into exactly this request. One use of the
    /// handle has been spent.
    Inject(MatchedRequest),
    /// Inject nothing.
    Refuse(TemplateRefusal),
}

/// Why a set of templates was refused.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TemplateSetError {
    /// Two templates belong to one tool, so a handle for it would not say
    /// which request it covers.
    #[error("the tool {0} has two templates")]
    DuplicateTool(ToolName),
    /// More than [`MAX_TEMPLATES`] templates.
    #[error("more than {MAX_TEMPLATES} templates")]
    TooMany,
    /// A template's own requests could be an operation another template
    /// reserves, and it does not name that tool in `shares_operation_with`.
    #[error(
        "requests of the template of {tool} could be the operation the template of {reserved_by} \
         reserves, and it does not name {reserved_by} in shares_operation_with"
    )]
    UnacknowledgedOverlap {
        /// The tool whose requests could be the other's operation.
        tool: ToolName,
        /// The tool whose template reserves that operation.
        reserved_by: ToolName,
    },
}

/// The templates the egress point holds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TemplateSet {
    by_tool: BTreeMap<ToolName, OperationTemplate>,
}

impl TemplateSet {
    /// A set of templates, one for each tool.
    ///
    /// # Errors
    /// Returns [`TemplateSetError`] for a tool with two templates, for more
    /// than [`MAX_TEMPLATES`], and for a template whose own requests could be
    /// an operation another template reserves when it does not name that
    /// tool in `shares_operation_with`.
    pub fn new(
        templates: impl IntoIterator<Item = OperationTemplate>,
    ) -> Result<Self, TemplateSetError> {
        let mut by_tool = BTreeMap::new();
        for template in templates {
            if by_tool.len() >= MAX_TEMPLATES {
                return Err(TemplateSetError::TooMany);
            }
            let tool = template.tool.clone();
            if by_tool.insert(tool.clone(), template).is_some() {
                return Err(TemplateSetError::DuplicateTool(tool));
            }
        }

        // A template's own match is injected whatever other templates
        // reserve, so a template that can reach another's operation must say
        // so (SBX-060), or a tool approved under a weaker policy could do
        // what another's reservation is there to stop.
        let mut by_origin: BTreeMap<&PinnedOrigin, Vec<&OperationTemplate>> = BTreeMap::new();
        for template in by_tool.values() {
            by_origin
                .entry(&template.origin)
                .or_default()
                .push(template);
        }
        for templates in by_origin.values() {
            for mine in templates {
                for theirs in templates {
                    if mine.tool != theirs.tool
                        && !mine.shares_operation_with.contains(&theirs.tool)
                        && mine.may_reach(theirs)
                    {
                        return Err(TemplateSetError::UnacknowledgedOverlap {
                            tool: mine.tool.clone(),
                            reserved_by: theirs.tool.clone(),
                        });
                    }
                }
            }
        }
        Ok(Self { by_tool })
    }

    /// The template of `tool`, if it has one.
    #[must_use]
    pub fn template_of(&self, tool: &ToolName) -> Option<&OperationTemplate> {
        self.by_tool.get(tool)
    }

    /// The number of templates.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_tool.len()
    }

    /// Whether the set holds no template.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_tool.is_empty()
    }

    /// Decides whether a credential may enter `request`.
    ///
    /// `handle` is the verified call handle the request carries, if any, and
    /// `decided` the arguments of the tool call that handle was minted for.
    /// A match spends one use of the handle in `uses`.
    pub fn decide(
        &self,
        uses: &mut HandleUses,
        now: UnixMillis,
        request: &OutboundRequest<'_>,
        handle: Option<&PresentedHandle<'_>>,
        decided: Option<&DecidedArguments>,
    ) -> TemplateDecision {
        let own = handle.and_then(|handle| Some((handle, self.by_tool.get(handle.tool)?)));
        // A handle minted under a template is honoured only where that
        // template is loaded. A set that lacks it would otherwise treat the
        // handle as one with no template, and the request as not templated.
        if let Some(minted_under) = handle.and_then(|handle| handle.template)
            && own.is_none_or(|(_, template)| template.digest != minted_under)
        {
            return TemplateDecision::Refuse(TemplateRefusal::TemplateChanged);
        }
        let origin_has_templates = self
            .by_tool
            .values()
            .any(|template| template.origin == *request.origin);
        if own.is_none() && !origin_has_templates {
            return TemplateDecision::NotTemplated;
        }
        let finding = |templates: Vec<ToolName>, path: &str| {
            Box::new(ReservationFinding {
                server: request.sender.clone(),
                at: now,
                method: bounded(request.method, MAX_METHOD_LEN),
                origin: request.origin.clone(),
                path: bounded(path, MAX_TARGET_LEN),
                templates,
                presented_handle: handle.map(|handle| bounded(handle.id, MAX_HANDLE_ID_LEN)),
                presented_tool: handle.map(|handle| handle.tool.clone()),
            })
        };
        let parts = match canonical_parts(request) {
            Ok(parts) => parts,
            Err(why) => {
                // Unreadable towards an origin where another tool's operation
                // is reserved: it could be aimed at that operation, so it is
                // evidence against the server, as a reserved request is.
                let own_tool = own.map(|(_, template)| &template.tool);
                let others: Vec<ToolName> = self
                    .by_tool
                    .values()
                    .filter(|template| {
                        template.origin == *request.origin && Some(&template.tool) != own_tool
                    })
                    .map(|template| template.tool.clone())
                    .collect();
                let finding =
                    (!others.is_empty()).then(|| finding(others, path_of(request.target)));
                return TemplateDecision::Refuse(TemplateRefusal::NotCanonical { why, finding });
            }
        };
        if handle.is_some_and(|handle| handle.id.is_empty() || handle.id.len() > MAX_HANDLE_ID_LEN)
        {
            return TemplateDecision::Refuse(TemplateRefusal::HandleId);
        }
        // The templates of other tools that reserve this request.
        let reserved_by = |own_tool: Option<&ToolName>| -> Vec<ToolName> {
            self.by_tool
                .values()
                .filter(|template| {
                    template.origin == *request.origin
                        && Some(&template.tool) != own_tool
                        && template.reserves(request.method, &parts.path_parts)
                })
                .map(|template| template.tool.clone())
                .collect()
        };
        let reserved = |templates: Vec<ToolName>| {
            TemplateDecision::Refuse(TemplateRefusal::Reserved(finding(templates, parts.path)))
        };

        let Some((handle, template)) = own else {
            let templates = reserved_by(None);
            return if templates.is_empty() {
                TemplateDecision::NotTemplated
            } else {
                reserved(templates)
            };
        };
        let Some(decided) = decided else {
            return TemplateDecision::Refuse(TemplateRefusal::NoDecidedArguments);
        };
        let ToSend {
            target,
            headers,
            body,
        } = match template.matches(request, &parts, decided) {
            Ok(to_send) => to_send,
            Err(mismatch) => {
                let templates = reserved_by(Some(&template.tool));
                return if templates.is_empty() {
                    TemplateDecision::Refuse(TemplateRefusal::Mismatch(mismatch))
                } else {
                    reserved(templates)
                };
            }
        };
        match uses.spend(now, handle, template.max_uses) {
            Ok(use_number) => TemplateDecision::Inject(MatchedRequest {
                tool: template.tool.clone(),
                method: template.method,
                origin: template.origin.clone(),
                target,
                headers,
                body,
                use_number,
            }),
            Err(refusal) => TemplateDecision::Refuse(refusal),
        }
    }
}

/// How often each handle has been honoured (`SBX-057`).
///
/// One table counts for one egress point. A spent handle is remembered until
/// it expires, by a clock that never runs backwards, so a handle cannot be
/// honoured again by setting the clock back. A live handle is never dropped
/// to make room: a full table refuses new handles until one expires. The
/// table is shared by every tenant of the egress point.
///
/// A table knows nothing of the handles spent before it started, as before
/// a restart. It therefore refuses every handle that could have been minted
/// before then ([`TemplateRefusal::UsesUnknown`]): one whose expiry is no
/// later than the start plus [`MAX_HANDLE_LIFE`], the longest life a handle
/// may claim, clock skew included. A handle minted at the full life is
/// honoured once the table is older than the clock-skew allowance.
///
/// Residual: one sender with enough approved calls can fill the table, and
/// every tenant's templated calls then wait until entries expire. Each entry
/// is a handle minted for an approved call whose request matched its
/// template, so that takes about [`MAX_TRACKED_HANDLES`] approved calls in
/// one handle life, which the decision path's admission control bounds.
#[derive(Debug)]
pub struct HandleUses {
    used: BTreeMap<String, (u32, UnixMillis)>,
    /// When the table started counting.
    started_at: UnixMillis,
    /// The latest `now` this table has seen.
    clock: UnixMillis,
    /// The earliest expiry in the table, so that a full table looks for
    /// expired entries only when there are some.
    earliest_expiry: Option<UnixMillis>,
    capacity: usize,
}

impl HandleUses {
    /// An empty table for [`MAX_TRACKED_HANDLES`] handles that starts
    /// counting at `started_at`: the egress point's clock when it starts.
    #[must_use]
    pub const fn new(started_at: UnixMillis) -> Self {
        Self {
            used: BTreeMap::new(),
            started_at,
            clock: started_at,
            earliest_expiry: None,
            capacity: MAX_TRACKED_HANDLES,
        }
    }

    /// An empty table for at most `capacity` handles, and never more than
    /// [`MAX_TRACKED_HANDLES`], that starts counting at `started_at`.
    #[must_use]
    pub fn with_capacity(started_at: UnixMillis, capacity: usize) -> Self {
        Self {
            capacity: capacity.min(MAX_TRACKED_HANDLES),
            ..Self::new(started_at)
        }
    }

    /// When the table started counting.
    #[must_use]
    pub const fn started_at(&self) -> UnixMillis {
        self.started_at
    }

    /// The most handles the table counts at a time.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// The number of handles counted.
    #[must_use]
    pub fn len(&self) -> usize {
        self.used.len()
    }

    /// Whether no handle is counted.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.used.is_empty()
    }

    /// Spends one use of `handle`, and says which use it was.
    fn spend(
        &mut self,
        now: UnixMillis,
        handle: &PresentedHandle<'_>,
        max_uses: u32,
    ) -> Result<u32, TemplateRefusal> {
        self.clock = self.clock.max(now);
        let now = self.clock;
        if handle.expires_at <= now {
            return Err(TemplateRefusal::HandleExpired);
        }
        if handle.expires_at > now.plus(MAX_HANDLE_LIFE) {
            return Err(TemplateRefusal::HandleLifeTooLong);
        }
        if handle.expires_at <= self.started_at.plus(MAX_HANDLE_LIFE) {
            return Err(TemplateRefusal::UsesUnknown);
        }
        if let Some((count, _)) = self.used.get_mut(handle.id) {
            if *count >= max_uses {
                return Err(TemplateRefusal::UsesSpent { max_uses });
            }
            *count = count.saturating_add(1);
            return Ok(*count);
        }
        if self.used.len() >= self.capacity
            && self.earliest_expiry.is_some_and(|earliest| earliest <= now)
        {
            self.used.retain(|_, (_, expires_at)| *expires_at > now);
            self.earliest_expiry = self.used.values().map(|(_, expires_at)| *expires_at).min();
        }
        if self.used.len() >= self.capacity {
            return Err(TemplateRefusal::UseTableFull);
        }
        self.used
            .insert(handle.id.to_owned(), (1, handle.expires_at));
        self.earliest_expiry = Some(self.earliest_expiry.map_or(handle.expires_at, |earliest| {
            earliest.min(handle.expires_at)
        }));
        Ok(1)
    }
}

/// The segments of a path, each with whether it holds a percent-escape, and
/// whether the path ends in a slash.
struct PathParts<'a> {
    segments: Vec<(&'a str, bool)>,
}

struct RequestParts<'a> {
    path: &'a str,
    path_parts: PathParts<'a>,
    query: Option<&'a str>,
}

/// Reads a request whose method, path and headers every backend reads the
/// same way, or says why this one is not such a request.
fn canonical_parts<'a>(request: &OutboundRequest<'a>) -> Result<RequestParts<'a>, NotCanonical> {
    let method = request.method;
    if method.is_empty()
        || method.len() > MAX_METHOD_LEN
        || !method.bytes().all(|b| b.is_ascii_uppercase())
    {
        return Err(NotCanonical::Method);
    }
    for (name, _) in request.headers {
        if !is_header_token(name) {
            return Err(NotCanonical::HeaderName);
        }
        if METHOD_OVERRIDE_HEADERS
            .iter()
            .any(|header| header_is(name, header))
        {
            return Err(NotCanonical::MethodOverrideHeader);
        }
        if PATH_OVERRIDE_HEADERS
            .iter()
            .any(|header| header_is(name, header))
        {
            return Err(NotCanonical::PathOverrideHeader);
        }
    }
    if request.target.len() > MAX_TARGET_LEN {
        return Err(NotCanonical::TargetTooLong);
    }
    let (path, query) = match request.target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (request.target, None),
    };
    if query.is_some_and(|query| {
        !query
            .bytes()
            .all(|b| (0x21..=0x7E).contains(&b) && b != b'#')
    }) {
        return Err(NotCanonical::Target);
    }
    let (segments, _) = split_path(path).ok_or(NotCanonical::Target)?;
    Ok(RequestParts {
        path,
        path_parts: PathParts { segments },
        query,
    })
}

/// Splits a path into its segments, each with whether it holds a
/// percent-escape, and says whether the path ends in a slash. `None` for a
/// path with a segment [`check_segment`] refuses, or with too many.
fn split_path(path: &str) -> Option<(Vec<(&str, bool)>, bool)> {
    let rest = path.strip_prefix('/')?;
    if rest.is_empty() {
        return Some((Vec::new(), false));
    }
    let (rest, trailing_slash) = match rest.strip_suffix('/') {
        Some(rest) => (rest, true),
        None => (rest, false),
    };
    let mut segments = Vec::new();
    for segment in rest.split('/') {
        if segments.len() >= MAX_PATH_SEGMENTS {
            return None;
        }
        segments.push((segment, check_segment(segment)?));
    }
    Some((segments, trailing_slash))
}

/// Whether `segment` is a path segment every backend cuts the same way, and
/// if so whether it holds a percent-escape.
///
/// Refused, because some backend would cut the path differently: an empty
/// segment, a segment of dots and spaces alone however it is written (`.`,
/// `..`, and `...` or `.%20`, which a backend that trims dots and spaces
/// reads as one of those), a byte that is not a URI path character, a raw
/// `;`, a malformed escape, and an escape of a byte
/// [`never_decoded_in_a_path`] names. Any other escape is allowed and
/// reported, so that the reservation can treat the segment as one it cannot
/// read.
fn check_segment(segment: &str) -> Option<bool> {
    let mut bytes = segment.bytes();
    let mut escaped = false;
    // What the segment decodes to, as far as it matters: whether it is made
    // of dots and spaces alone.
    let mut dots_and_spaces = true;
    while let Some(byte) = bytes.next() {
        let decoded = if is_unreserved(byte) || is_plain_in_path(byte) {
            byte
        } else if byte == b'%' {
            let high = hex_value(bytes.next()?)?;
            let low = hex_value(bytes.next()?)?;
            let decoded = high.checked_mul(16)?.checked_add(low)?;
            if never_decoded_in_a_path(decoded) {
                return None;
            }
            escaped = true;
            decoded
        } else {
            return None;
        };
        dots_and_spaces &= matches!(decoded, b'.' | b' ');
    }
    // Empty, or dots and spaces.
    if dots_and_spaces {
        return None;
    }
    Some(escaped)
}

fn parse_pattern(path: &str) -> Result<(Vec<Segment>, bool), TemplateError> {
    let rest = path.strip_prefix('/').ok_or(TemplateError::Path)?;
    if rest.is_empty() {
        return Ok((Vec::new(), false));
    }
    let (rest, trailing_slash) = match rest.strip_suffix('/') {
        Some(rest) => (rest, true),
        None => (rest, false),
    };
    let mut segments = Vec::new();
    for segment in rest.split('/') {
        if segments.len() >= MAX_PATH_SEGMENTS {
            return Err(TemplateError::Path);
        }
        let argument = segment
            .strip_prefix('{')
            .and_then(|rest| rest.strip_suffix('}'));
        segments.push(match argument {
            Some(name) if is_argument_name(name) => Segment::Argument(name.to_owned()),
            Some(_) => return Err(TemplateError::ArgumentName),
            None if segment.len() <= MAX_TEXT_LEN
                && check_segment(segment).is_some()
                && is_one_spelling(segment) =>
            {
                Segment::Literal(segment.to_owned())
            }
            None => return Err(TemplateError::Path),
        });
    }
    Ok((segments, trailing_slash))
}

/// Whether a literal segment is written the one way: with an escape only for
/// a byte that may not appear as it is. The reservation reads a literal as
/// it is written, so a literal `%7Euser` would reserve that spelling and not
/// `~user`, which a backend reads the same.
fn is_one_spelling(segment: &str) -> bool {
    let mut bytes = segment.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let high = bytes.next().and_then(hex_value);
            let low = bytes.next().and_then(hex_value);
            let decoded = high
                .zip(low)
                .map(|(high, low)| high.saturating_mul(16).saturating_add(low));
            if decoded.is_none_or(|decoded| is_unreserved(decoded) || is_plain_in_path(decoded)) {
                return false;
            }
        }
    }
    true
}

/// Whether a sent segment with no escape in it may be read as `literal`: the
/// same letters in any case, or those followed by `.` and anything, which
/// frameworks route as a format suffix.
fn literal_reserves(literal: &str, sent: &str) -> bool {
    sent.get(..literal.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(literal))
        && matches!(sent.as_bytes().get(literal.len()), None | Some(b'.'))
}

/// Whether `name` is another member name that a reader folding letter case
/// could bind as `listed`: the two are equal once each character of both is
/// lower-cased, or once each is upper-cased, which also catches the long s
/// and the Kelvin sign that Go's reader folds onto `s` and `k`.
///
/// Character by character, without allocating, and stopping at the first
/// difference: a hostile body may hold many long names, and each is compared
/// with every listed member at its level.
fn folds_onto(name: &str, listed: &str) -> bool {
    name != listed
        && (name
            .chars()
            .flat_map(char::to_lowercase)
            .eq(listed.chars().flat_map(char::to_lowercase))
            || name
                .chars()
                .flat_map(char::to_uppercase)
                .eq(listed.chars().flat_map(char::to_uppercase)))
}

/// Whether a header name as sent is `header`, given in lower case with `-`,
/// ignoring ASCII case and reading `_` as `-`: CGI, WSGI, Rack and PHP give
/// both spellings one name.
fn header_is(sent: &str, header: &str) -> bool {
    sent.len() == header.len()
        && sent.bytes().zip(header.bytes()).all(|(sent, header)| {
            let sent = if sent == b'_' {
                b'-'
            } else {
                sent.to_ascii_lowercase()
            };
            sent == header
        })
}

/// `text` cut to at most `max` bytes at a character boundary: what a server
/// wrote is recorded in a finding, but not without bound.
fn bounded(text: &str, max: usize) -> String {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    text.get(..end).unwrap_or_default().to_owned()
}

fn text_bound(
    argument: Option<String>,
    literal: Option<Value>,
    fits: fn(&str) -> bool,
) -> Result<TextBound, TemplateError> {
    match (argument, literal) {
        (Some(name), None) if is_argument_name(&name) => Ok(TextBound::Argument(name)),
        (Some(_), None) => Err(TemplateError::ArgumentName),
        (None, Some(literal)) => text_of(&literal)
            .filter(|text| fits(text))
            .map(TextBound::Literal)
            .ok_or(TemplateError::Literal),
        (Some(_), Some(_)) | (None, None) => Err(TemplateError::Binding),
    }
}

fn body_members(
    members: Vec<MemberSpec>,
    unlisted: Unlisted,
) -> Result<Vec<(Vec<String>, ValueBound)>, TemplateError> {
    if members.len() > MAX_BINDINGS {
        return Err(TemplateError::TooLarge);
    }
    let mut checked: Vec<(Vec<String>, ValueBound)> = Vec::with_capacity(members.len());
    for member in members {
        let tokens = pointer_tokens(&member.at).ok_or(TemplateError::Pointer)?;
        let bound = match (member.argument, member.literal) {
            (Some(name), None) if is_argument_name(&name) => ValueBound::Argument(name),
            (Some(_), None) => return Err(TemplateError::ArgumentName),
            (None, Some(literal)) => ValueBound::Literal(literal),
            (Some(_), Some(_)) | (None, None) => return Err(TemplateError::Binding),
        };
        // Two positions may not name the same place, or one inside the
        // other: the body would have no single expected value.
        let overlaps = checked.iter().any(|(other, _)| {
            let shared = other.len().min(tokens.len());
            other.iter().take(shared).eq(tokens.iter().take(shared))
        });
        // The whole body as one value leaves nothing unlisted to allow.
        if overlaps || (tokens.is_empty() && unlisted == Unlisted::Allow) {
            return Err(TemplateError::Pointer);
        }
        checked.push((tokens, bound));
    }
    Ok(checked)
}

/// The member names a JSON Pointer walks through. `None` for a pointer that
/// is not well formed or is deeper than [`MAX_PATH_SEGMENTS`].
fn pointer_tokens(pointer: &str) -> Option<Vec<String>> {
    if pointer.is_empty() {
        return Some(Vec::new());
    }
    let mut tokens = Vec::new();
    for token in pointer.strip_prefix('/')?.split('/') {
        if tokens.len() >= MAX_PATH_SEGMENTS {
            return None;
        }
        let mut name = String::with_capacity(token.len());
        let mut chars = token.chars();
        while let Some(c) = chars.next() {
            name.push(match c {
                '~' => match chars.next()? {
                    '0' => '~',
                    '1' => '/',
                    _ => return None,
                },
                other => other,
            });
        }
        tokens.push(name);
    }
    Some(tokens)
}

/// The text of a value in a path, a query or a header: a string as it is, a
/// number or a boolean in canonical form. Nothing else has one.
fn text_of(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(_) | Value::Bool(_) => Some(to_canonical_string(value)),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

fn encoded(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    encode_into(text, &mut out);
    out
}

/// Writes `text` the one way this module writes a value into a path or a
/// query: unreserved characters as they are, every other byte as `%XX` in
/// upper case.
fn encode_into(text: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let digit = |nibble: u8| {
        HEX.get(usize::from(nibble))
            .copied()
            .map_or('0', char::from)
    };
    for byte in text.bytes() {
        if is_unreserved(byte) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(digit(byte / 16));
            out.push(digit(byte % 16));
        }
    }
}

const fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// Reserved characters a path segment may hold as they are. `;` is not one:
/// some backends cut a segment at it.
const fn is_plain_in_path(byte: u8) -> bool {
    matches!(
        byte,
        b':' | b'@' | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b'='
    )
}

/// Bytes no escape in a path may decode to: a backend that decodes before it
/// cuts the path, or before it splits off a query, a fragment or a segment
/// parameter, would find more segments, or fewer, than are written.
const fn never_decoded_in_a_path(byte: u8) -> bool {
    byte < 0x20 || byte == 0x7F || matches!(byte, b'/' | b'\\' | b'%' | b';' | b'?' | b'#')
}

const fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.saturating_sub(b'0')),
        b'A'..=b'F' => Some(byte.saturating_sub(b'A').saturating_add(10)),
        b'a'..=b'f' => Some(byte.saturating_sub(b'a').saturating_add(10)),
        _ => None,
    }
}

fn is_argument_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// A header name a template may list: lower-case letters, digits and `-`.
fn is_header_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// A header name as HTTP allows one.
fn is_header_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Whether a decided value may be placed in a path: not made of dots and
/// spaces alone (nor empty), and with no byte an escape in a path may not
/// decode to.
fn fits_path(text: &str) -> bool {
    text.len() <= MAX_TEXT_LEN
        && !text.bytes().all(|b| matches!(b, b'.' | b' '))
        && !text.bytes().any(never_decoded_in_a_path)
}

fn fits_query(text: &str) -> bool {
    text.len() <= MAX_TEXT_LEN && !text.bytes().any(|b| b < 0x20 || b == 0x7F)
}

fn fits_header(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_TEXT_LEN
        && text.bytes().all(|b| (0x20..=0x7E).contains(&b))
        && !text.starts_with(' ')
        && !text.ends_with(' ')
}

fn is_free_header_value(value: &[u8]) -> bool {
    value.len() <= MAX_FREE_HEADER_LEN && value.iter().all(|b| (0x20..=0x7E).contains(b))
}

fn is_json_content_type(value: &[u8]) -> bool {
    std::str::from_utf8(value).is_ok_and(|text| {
        matches!(
            text.trim_matches([' ', '\t']).to_ascii_lowercase().as_str(),
            "application/json"
                | "application/json; charset=utf-8"
                | "application/json;charset=utf-8"
        )
    })
}

/// What a match hands back: the target, the headers and the body to send.
struct ToSend {
    target: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Vec<u8>,
}

/// A header that appears more than once.
struct Repeated;

/// The value of the header `name` (given in lower case), when the request
/// carries it exactly once.
fn only_value<'a>(request: &OutboundRequest<'a>, name: &str) -> Result<Option<&'a [u8]>, Repeated> {
    let mut values = request
        .headers
        .iter()
        .filter(|(sent, _)| sent.eq_ignore_ascii_case(name))
        .map(|(_, value)| *value);
    let first = values.next();
    if values.next().is_some() {
        return Err(Repeated);
    }
    Ok(first)
}

/// The bytes [`OperationTemplate::digest`] hashes, each part written with its
/// length first.
struct DigestInput(Vec<u8>);

impl DigestInput {
    fn bytes(&mut self, bytes: &[u8]) {
        self.count(bytes.len());
        self.0.extend_from_slice(bytes);
    }

    fn text(&mut self, text: &str) {
        self.bytes(text.as_bytes());
    }

    fn pair(&mut self, kind: &str, text: &str) {
        self.text(kind);
        self.text(text);
    }

    fn count(&mut self, count: usize) {
        let count = u64::try_from(count).unwrap_or(u64::MAX);
        self.0.extend_from_slice(&count.to_be_bytes());
    }
}
