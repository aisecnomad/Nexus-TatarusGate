//! The Approval Verifier's whole HTTP surface (`APR-011`, `APR-016`, `APR-026`,
//! `APR-067`, `APR-077`).
//!
//! The Verifier is deliberately small: one template and one ceremony. This
//! module is that surface as pure functions, so the process around it has
//! nothing to decide.
//!
//! - [`route`] names the only two requests the origin answers: `GET` of a
//!   ticket's signing page and `POST` of the ceremony's result for it.
//!   Everything else is refused without reading a body.
//! - [`render_signing_page`] writes the one template from a
//!   [`SigningPageView`]. Every value from the ticket goes through one escaping
//!   function into element text or a quoted attribute, and every value shown
//!   as text sits inside `<bdo dir="ltr">`, so that what the approver reads is
//!   in the order it was signed in (see below). No value is ever written into
//!   a script, a URL or a style. The view, the challenge and the payment terms
//!   arrive as separate arguments, so the function refuses a set that is not
//!   for one request ([`PageError::ChallengeForAnotherRequest`],
//!   [`PageError::TermsForAnotherRequest`]).
//! - [`SECURITY_HEADERS`] and the policy [`content_security_policy`] returns go
//!   on every response. The policy allows one script, named by its hash, and
//!   nothing else: no other script, no style, no image, no frame, no form
//!   target, and connections only back to this origin.
//! - [`parse_submission`] reads what the page posts back: one strict JSON
//!   object with a fixed set of members and bounded sizes.
//!
//! # Reading order
//!
//! A right-to-left letter makes a browser lay the digits and punctuation next
//! to it out in a different order than the text holds them, with no control
//! character involved for the display sanitizer to find. In headless Chromium,
//! on a left-to-right page, the text `12 U+05D0 34 U+05D1 56` is drawn as
//! `12 56 U+05D1 34 U+05D0`: two digit groups change places. An account number
//! or a reference the approver compares by eye could then differ from the
//! value signed. `<bdo dir="ltr">` is an HTML attribute, so it works under a
//! policy that allows no style, and it makes the browser draw the characters
//! in the order they are stored. The cost: text in a right-to-left language is
//! drawn in that order too, which reads backwards to a person who reads it, so
//! the page says in a row of its own when any value holds right-to-left text.
//!
//! # What the page cannot leak
//!
//! The keyed entry code is not an input to anything here. A
//! [`SigningPageView`] cannot hold one, so the response cannot contain it
//! (`APR-067`); in entry mode the page has an empty box the approver types
//! into.
//!
//! # What this module is not
//!
//! A server. Nothing here listens, authenticates the Verifier to the Token
//! Service, reads a ticket or terminates TLS.
//!
//! # What has been run in a browser
//!
//! No test in CI executes the page's script. It was run once, by hand, in
//! Chromium, under the policy and headers this module writes, with the
//! browser's virtual authenticator answering the standard ceremony: the
//! script ran from its hash, posted a body with no cookie and no referrer,
//! and [`parse_submission`] read that body. The first two `ignored` tests in
//! `tests/verifier_page.rs` (`dump_a_page_for_a_browser` and
//! `the_body_a_browser_posted_is_read`) are the two ends of that check. The
//! payment confirmation path was not run: that browser has no virtual
//! authenticator for it, and no other browser was tried.
//!
//! The script's control flow (which ceremony it runs, when it stops, when it
//! tells the browser a payment succeeded) is run against stand-ins for the
//! browser's objects under Node by the `ignored` test
//! `the_page_script_runs_against_stand_ins_under_node`
//! (`tests/fixtures/page_script/harness.mjs`). When it was written, each of 14
//! deliberate changes to the script failed at least one of its checks. That
//! shows the flow and nothing about a browser's behaviour.
//!
//! The reading order above was checked by hand in headless Chromium, the one
//! engine tried, by `tests/fixtures/page_script/bidi_order.cjs`: five strings
//! mixing right-to-left letters and digit groups were drawn in stored order
//! with the element and were reordered without it.
//!
//! # Open
//!
//! - Whether a browser applies this page's policy to the fetch of the payment
//!   instrument's icon is not known. The policy allows no image
//!   (`default-src 'none'`) and the route table has no static file, so there
//!   is nowhere to serve an icon from yet. A deployment that finds the dialog
//!   will not show without one must serve the icon from this origin and add
//!   `img-src 'self'`; [`render_signing_page`] already refuses an icon on any
//!   other origin.
//! - The page does not show `sub`, the actor chain, the expiry, the tool pin or
//!   the holding rules, and a value longer than the display limit is cut with
//!   only a count to say so.
//! - Only `GET` of the page and the refusals carry the header set through this
//!   module. [`result_response`] is the one builder for the reply to the
//!   ceremony's `POST`; a handler that writes its own reply writes its own
//!   headers.

use tatarus_canon::{Limits, Value, parse};
use tatarus_core::{DataZone, RuleId, Sha256Digest, TicketId};
use tatarus_crypto::{b64url_decode_strict, b64url_encode, sha256};
use tatarus_registry::CredentialId;

use crate::display::{PreviewBanner, SigningPageCode, SigningPageView};
use crate::payment::PaymentTerms;
use crate::ticket::{ChallengeId, Ticket};
use crate::webauthn::{
    AssertionResponse, MAX_AUTHENTICATOR_DATA_BYTES, MAX_CLIENT_DATA_BYTES, RelyingParty,
    encoded_webauthn_challenge,
};

/// Path prefix of both routes. A ticket's page is `/t/<ticket id>`.
pub const TICKET_PATH_PREFIX: &str = "/t/";

/// Path suffix of the ceremony result: `/t/<ticket id>/assertion`.
pub const ASSERTION_PATH_SUFFIX: &str = "/assertion";

/// The largest body [`parse_submission`] reads.
pub const MAX_SUBMISSION_BYTES: usize = 16 * 1024;

/// The longest signature accepted, in bytes. An ES256 signature in DER is at
/// most 72 bytes and an Ed25519 signature is 64.
pub const MAX_SIGNATURE_BYTES: usize = 128;

/// The longest typed code accepted, in characters. A code is 8 characters; the
/// margin is for separators a person may type.
pub const MAX_TYPED_CODE_CHARS: usize = 16;

/// The most credentials the page is told about.
pub const MAX_ALLOWED_CREDENTIALS: usize = 16;

/// How long the browser waits for the authenticator, in milliseconds.
pub const CEREMONY_TIMEOUT_MS: u32 = 120_000;

/// Headers every response from the Verifier's origin carries, beside
/// `Content-Type` and the policy from [`content_security_policy`].
///
/// - Nothing may frame the page (`X-Frame-Options`, and `frame-ancestors` in
///   the policy), so it cannot be overlaid.
/// - Nothing is cached, so a ticket's page is never shown from a stale copy.
/// - No referrer is sent, so a ticket id does not leave in a header.
/// - The page is isolated from every other origin's windows and resources.
/// - Only credential lookup and payment are permitted features, and only for
///   this origin.
pub const SECURITY_HEADERS: [(&str, &str); 9] = [
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "DENY"),
    ("referrer-policy", "no-referrer"),
    ("cache-control", "no-store"),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    ("cross-origin-embedder-policy", "require-corp"),
    (
        "permissions-policy",
        "publickey-credentials-get=(self), payment=(self), camera=(), geolocation=(), microphone=()",
    ),
    (
        "strict-transport-security",
        "max-age=63072000; includeSubDomains",
    ),
];

/// A request the Verifier answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifierRoute {
    /// `GET /t/<ticket id>`: the signing page for one ticket.
    SigningPage {
        /// The ticket the page is for.
        ticket: TicketId,
    },
    /// `POST /t/<ticket id>/assertion`: the result of the ceremony.
    SubmitAssertion {
        /// The ticket the assertion is for.
        ticket: TicketId,
    },
}

/// Why a request is not one the Verifier answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RouteRefusal {
    /// The path is not a ticket's page or its ceremony result.
    #[error("no such page")]
    NotFound,
    /// The path exists and the method is not the one it takes.
    #[error("method not allowed")]
    MethodNotAllowed {
        /// The one method the path takes, for the `Allow` header.
        allow: &'static str,
    },
}

/// Names the request, or refuses it (`APR-011`).
///
/// `target` is the request target as received: a path, and nothing else. A
/// query, a fragment, a trailing slash, an encoded character, an empty
/// segment and a ticket id that is not in its one canonical spelling are all
/// [`RouteRefusal::NotFound`], so each page has exactly one address.
///
/// # Errors
/// [`RouteRefusal`] for every request that is not one of the two.
pub fn route(method: &str, target: &str) -> Result<VerifierRoute, RouteRefusal> {
    let rest = target
        .strip_prefix(TICKET_PATH_PREFIX)
        .ok_or(RouteRefusal::NotFound)?;
    let (id, is_submission) = match rest.strip_suffix(ASSERTION_PATH_SUFFIX) {
        Some(id) => (id, true),
        None => (rest, false),
    };
    // One spelling only. `TicketId::parse` takes `apr-` and a canonical
    // lower-case UUID and keeps the text it was given, so whatever parses is
    // already the canonical spelling and a padded, upper-case or encoded form
    // is refused here. A test for each such form holds that to account: a
    // `parse` that normalised would give one ticket several addresses.
    let ticket = TicketId::parse(id).map_err(|_| RouteRefusal::NotFound)?;
    let (wanted, found) = if is_submission {
        ("POST", VerifierRoute::SubmitAssertion { ticket })
    } else {
        ("GET", VerifierRoute::SigningPage { ticket })
    };
    if method == wanted {
        Ok(found)
    } else {
        Err(RouteRefusal::MethodNotAllowed { allow: wanted })
    }
}

/// What the page needs to run the ceremony for one holding rule: the
/// challenge the Token Service issued and the credentials it may be answered
/// with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CeremonyRequest {
    /// The challenge's identifier, from [`crate::Ticket::issue_challenge`].
    pub challenge_id: ChallengeId,
    /// The challenge, base64url, from the same call.
    pub challenge: String,
    /// The holding rule the challenge was issued for.
    pub rule: RuleId,
    /// Credentials of the approvers eligible for the rule. Empty lets the
    /// authenticator offer any credential it holds for the relying party.
    pub credentials: Vec<CredentialId>,
    /// Which ceremony the page runs, and for a payment what the browser's own
    /// dialog must show.
    pub payment: PaymentCeremony,
}

/// Which ceremony a signing page runs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PaymentCeremony {
    /// The standard ceremony only.
    #[default]
    Standard,
    /// The browser's payment dialog where it has one, and the standard
    /// ceremony where it has none (`APR-077`). The Token Service accepts
    /// either, so a page that lies can choose the standard one.
    Offered(PaymentTerms),
    /// The browser's payment dialog and nothing else: where the browser
    /// cannot show it, the page stops and says so. For a ticket registered
    /// with [`crate::PaymentPolicy::Required`].
    Required(PaymentTerms),
}

impl PaymentCeremony {
    /// The ceremony a ticket requires: [`PaymentCeremony::Required`] with the
    /// ticket's own terms for a ticket registered with
    /// [`crate::PaymentPolicy::Required`], and [`PaymentCeremony::Standard`]
    /// for any other. A handler that offers the dialog on a ticket that does
    /// not require it builds [`PaymentCeremony::Offered`] from
    /// [`PaymentTerms::from_ticket`] itself.
    #[must_use]
    pub fn required_by(ticket: &Ticket) -> Self {
        ticket
            .required_payment_terms()
            .map_or(Self::Standard, |terms| Self::Required(terms.clone()))
    }

    /// The terms the dialog must show, if the page runs it.
    #[must_use]
    pub const fn terms(&self) -> Option<&PaymentTerms> {
        match self {
            Self::Standard => None,
            Self::Offered(terms) | Self::Required(terms) => Some(terms),
        }
    }
}

/// Why a page was not rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PageError {
    /// More than [`MAX_ALLOWED_CREDENTIALS`] credentials were given.
    #[error("too many credentials for one page")]
    TooManyCredentials,
    /// The challenge is not unpadded base64url of 32 bytes.
    #[error("the challenge is not one the Token Service issues")]
    Challenge,
    /// The view's request digest is not a digest.
    #[error("the view's request digest is malformed")]
    ViewDigest,
    /// The challenge is not the one derived from the challenge identifier and
    /// the view's request digest: it was issued for another request.
    #[error("the challenge was issued for another request than the view shows")]
    ChallengeForAnotherRequest,
    /// The payment terms were read from another request than the view shows.
    #[error("the payment terms are for another request than the view shows")]
    TermsForAnotherRequest,
    /// The payment instrument's icon is not on this Verifier's origin.
    #[error("the payment instrument's icon is not on the Verifier's origin")]
    IconNotOnThisOrigin,
}

/// One response from the Verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageResponse {
    /// The HTTP status.
    pub status: u16,
    /// Every header of the response, names in lower case.
    pub headers: Vec<(&'static str, String)>,
    /// The body.
    pub body: String,
}

/// The one script the page runs. It reads its inputs from `data-` attributes
/// of the page, asks the browser for an assertion (a payment confirmation
/// where the page has payment terms and the browser can make one), and posts
/// the result to this ticket's ceremony endpoint. It writes only text into
/// the page, never markup.
pub const PAGE_SCRIPT: &str = r#"(function () {
  "use strict";
  var root = document.getElementById("approval");
  var status = document.getElementById("status");
  var button = document.getElementById("approve");
  var data = root.dataset;

  function say(text) { status.textContent = text; }

  function toBytes(text) {
    var pad = "=".repeat((4 - (text.length % 4)) % 4);
    var raw = atob(text.replace(/-/g, "+").replace(/_/g, "/") + pad);
    var bytes = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i += 1) { bytes[i] = raw.charCodeAt(i); }
    return bytes;
  }

  function toText(buffer) {
    var bytes = new Uint8Array(buffer);
    var raw = "";
    for (var i = 0; i < bytes.length; i += 1) { raw += String.fromCharCode(bytes[i]); }
    return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function credentialIds() {
    return data.credentials ? data.credentials.split(" ").map(toBytes) : [];
  }

  function standard() {
    return navigator.credentials.get({ publicKey: {
      challenge: toBytes(data.challenge),
      rpId: data.rpId,
      timeout: Number(data.timeout),
      userVerification: "required",
      allowCredentials: credentialIds().map(function (id) {
        return { type: "public-key", id: id };
      })
    } }).then(function (credential) {
      return { ceremony: "assertion", credential: credential };
    });
  }

  function payment() {
    var request = new PaymentRequest([{
      supportedMethods: "secure-payment-confirmation",
      data: {
        rpId: data.rpId,
        challenge: toBytes(data.challenge),
        credentialIds: credentialIds(),
        instrument: {
          displayName: data.instrumentName,
          icon: data.instrumentIcon,
          iconMustBeShown: false
        },
        payeeName: data.payee,
        timeout: Number(data.timeout)
      }
    }], { total: { label: "Total", amount: { currency: data.currency, value: data.amount } } });
    return request.canMakePayment().then(function (can) {
      if (!can) { return null; }
      return request.show().then(function (response) {
        // The dialog stays up until it is told how the payment went, and what
        // went is the server's answer, so it is told after the post, not before.
        return {
          ceremony: "payment",
          credential: response.details,
          finish: function (accepted) { return response.complete(accepted ? "success" : "fail"); }
        };
      });
    });
  }

  function confirm() {
    // The browser's own payment dialog where it has one and the credential
    // can use it. Without one the standard ceremony runs, unless the ticket
    // requires the dialog: then there is nothing else to run, and the page
    // stops. The server enforces that rule too; this only spares the approver
    // a ceremony that would be refused.
    var required = data.requirePayment === "true";
    function otherwise() {
      return required ? Promise.reject(new Error("payment-required")) : standard();
    }
    if (!(data.payee && typeof PaymentRequest === "function" && credentialIds().length > 0)) {
      return otherwise();
    }
    var offered;
    try { offered = payment(); } catch (unsupported) { return otherwise(); }
    return offered.then(function (result) { return result || otherwise(); });
  }

  function submit(result) {
    var response = result.credential.response;
    var body = {
      challengeId: data.challengeId,
      rule: data.rule,
      ceremony: result.ceremony,
      credentialId: toText(result.credential.rawId),
      authenticatorData: toText(response.authenticatorData),
      clientDataJSON: toText(response.clientDataJSON),
      signature: toText(response.signature)
    };
    var code = document.getElementById("entry-code");
    if (code) { body.code = code.value; }
    return fetch(location.pathname + "/assertion", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer"
    });
  }

  // Tells the browser's dialog how it went. The standard ceremony has no
  // dialog, and a dialog that cannot be told changes nothing about the result.
  function finish(result, accepted) {
    return new Promise(function (resolve) {
      resolve(result.finish ? result.finish(accepted) : undefined);
    }).catch(function () {});
  }

  button.addEventListener("click", function () {
    button.disabled = true;
    say("Waiting for your security key.");
    Promise.resolve().then(confirm).then(function (result) {
      return submit(result).then(function (reply) {
        return finish(result, reply.ok).then(function () { return reply; });
      }, function (failure) {
        return finish(result, false).then(function () { throw failure; });
      });
    }).then(function (reply) {
      say(reply.ok ? "Recorded. You can close this page." : "Not recorded. Nothing was approved.");
    }, function (failure) {
      say(failure && failure.message === "payment-required"
        ? "This approval needs a browser that can show the payment dialog. Nothing was approved."
        : "Not completed. Nothing was approved.");
      button.disabled = false;
    });
  });
}());
"#;

/// The `Content-Security-Policy` of every response.
///
/// It names [`PAGE_SCRIPT`] by its SHA-256 and allows no other script, from
/// any source or inline. With `default-src 'none'` nothing else loads at all:
/// no style, image, font, frame, worker or object. The page may connect only
/// to its own origin, may be framed by nothing, and has no base URL and no
/// form target to redirect.
#[must_use]
pub fn content_security_policy() -> String {
    format!(
        "default-src 'none'; script-src 'sha256-{}'; connect-src 'self'; \
         base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        standard_base64(sha256(PAGE_SCRIPT.as_bytes()).as_bytes())
    )
}

/// Renders the signing page for one ticket (`APR-026`).
///
/// The template is the same for every ticket: the same elements in the same
/// order. A value from the ticket appears only as element text or inside a
/// double-quoted attribute, escaped by one function.
///
/// The view, the challenge and the payment terms are three arguments, and
/// nothing in the page's HTML would show that they are for different tickets:
/// the table would say one request and the key would sign another. So they
/// are compared here. The challenge must be the one derived from its
/// identifier and the view's own `H`, and any payment terms must carry that
/// `H`.
///
/// # Errors
/// [`PageError`] when `ceremony` holds more credentials than a page takes, a
/// challenge that is not 32 bytes of base64url or was issued for another
/// request than the view shows, payment terms for another request, or an
/// instrument icon that is not on `rp`'s origin.
pub fn render_signing_page(
    view: &SigningPageView,
    rp: &RelyingParty,
    ceremony: &CeremonyRequest,
) -> Result<PageResponse, PageError> {
    if ceremony.credentials.len() > MAX_ALLOWED_CREDENTIALS {
        return Err(PageError::TooManyCredentials);
    }
    if b64url_decode_strict(&ceremony.challenge).map(|bytes| bytes.len()) != Ok(32) {
        return Err(PageError::Challenge);
    }
    let h = Sha256Digest::from_prefixed(&view.h_prefixed).map_err(|_| PageError::ViewDigest)?;
    if ceremony.challenge != encoded_webauthn_challenge(&ceremony.challenge_id, &h) {
        return Err(PageError::ChallengeForAnotherRequest);
    }
    if let Some(terms) = ceremony.payment.terms() {
        if terms.h() != &h {
            return Err(PageError::TermsForAnotherRequest);
        }
        // The browser fetches the icon for its own dialog. On another origin
        // that server would see every approval request and choose the picture.
        let on_this_origin = terms
            .instrument()
            .icon()
            .strip_prefix(rp.origin())
            .is_some_and(|rest| rest.starts_with('/'));
        if !on_this_origin {
            return Err(PageError::IconNotOnThisOrigin);
        }
    }
    let credentials: Vec<&str> = ceremony
        .credentials
        .iter()
        .map(CredentialId::as_str)
        .collect();

    let mut page = Html::default();
    page.raw(
        "<!doctype html>\n<html lang=\"en\" dir=\"ltr\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>Approval request</title>\n</head>\n<body>\n<main id=\"approval\"",
    );
    page.attribute("data-ticket", &view.ticket_id);
    page.attribute("data-rule", ceremony.rule.as_str());
    page.attribute(
        "data-challenge-id",
        &b64url_encode(ceremony.challenge_id.as_bytes()),
    );
    page.attribute("data-challenge", &ceremony.challenge);
    page.attribute("data-rp-id", rp.rp_id());
    page.attribute("data-timeout", &CEREMONY_TIMEOUT_MS.to_string());
    page.attribute("data-credentials", &credentials.join(" "));
    if let Some(terms) = ceremony.payment.terms() {
        if matches!(ceremony.payment, PaymentCeremony::Required(_)) {
            page.attribute("data-require-payment", "true");
        }
        page.attribute("data-payee", terms.payee_name());
        page.attribute("data-currency", terms.currency());
        page.attribute("data-amount", &terms.amount().to_text());
        page.attribute("data-instrument-name", terms.instrument().display_name());
        page.attribute("data-instrument-icon", terms.instrument().icon());
    }
    page.raw(">\n<h1>Approval request</h1>\n<dl>\n");
    page.row("Ticket", &view.ticket_id);
    page.row("Request digest", &view.h_prefixed);
    page.row("Backend", view.backend.as_str());
    page.row("Tool", view.tool.as_str());
    page.row("Target", view.target.as_str());
    page.raw("</dl>\n<h2>Arguments</h2>\n<table>\n<thead><tr><th>Name</th><th>Value</th><th>Record</th><th>Source</th><th>Found in</th><th>Warning</th></tr></thead>\n<tbody>\n");
    for argument in &view.arguments {
        page.raw("<tr>");
        page.cell(argument.name.as_str());
        page.cell(argument.canonical_value.as_str());
        page.cell(
            argument
                .referenced_record_name
                .as_ref()
                .map_or("", |name| name.as_str()),
        );
        page.cell(argument.source_label.as_str());
        let zones: Vec<&str> = argument.zones.iter().copied().map(zone_label).collect();
        page.cell(&zones.join(", "));
        page.cell(if argument.pasted_or_unattested {
            "Pasted or unattested"
        } else {
            ""
        });
        page.raw("</tr>\n");
    }
    page.raw("</tbody>\n</table>\n<h2>What this agent has read</h2>\n<dl>\n");
    page.row(
        "Untrusted content",
        yes_no(view.tree_taint.untrusted_content),
    );
    page.row("Sensitive data", yes_no(view.tree_taint.sensitive_data));
    page.raw("</dl>\n<h2>Running total</h2>\n<dl>\n");
    match view.cumulative_spend {
        Some(spend) => {
            page.row("So far", &spend.running_total_minor.to_string());
            page.row("This call", &spend.call_amount_minor.to_string());
            page.row(
                "After this call",
                &spend.projected_total_minor().to_string(),
            );
            page.row("Ceiling", &spend.ceiling_minor.to_string());
        }
        None => page.row("Limit", "No cumulative limit applies"),
    }
    page.raw("</dl>\n<h2>Preview</h2>\n<dl>\n");
    match &view.preview {
        PreviewBanner::EnforcedAtCommit { digest, summary } => {
            page.row("Preview", summary.as_str());
            page.row("Preview digest", &digest.to_prefixed());
            page.row(
                "At commit",
                "The backend refuses a change made after this preview",
            );
        }
        PreviewBanner::UnenforcedAfterDispatchWarning {
            digest,
            summary,
            warning,
        } => {
            page.row("Preview", summary.as_str());
            page.row("Preview digest", &digest.to_prefixed());
            page.row("At commit", warning);
        }
        PreviewBanner::NoLivePreviewExists { disclosure } => page.row("Preview", disclosure),
        PreviewBanner::NotApplicable => page.row("Preview", "This action needs no preview"),
    }
    page.raw("</dl>\n<h2>Findings</h2>\n<dl>\n");
    page.row(
        "Auditor",
        view.auditor_finding_label.unwrap_or("No finding to show"),
    );
    page.row(
        "Characters replaced for display",
        &view.total_sanitized_chars.to_string(),
    );
    page.row(
        "Values cut short for display",
        &view.total_truncated_fields.to_string(),
    );
    // After every value has been written, so the flag covers them all. Drawn
    // in the order stored, right-to-left text reads backwards, and the approver
    // is told that is why.
    let right_to_left = page.right_to_left;
    page.row(
        "Contains right-to-left text (shown in stored order)",
        yes_no(right_to_left),
    );
    page.raw("</dl>\n<h2>Confirm</h2>\n");
    match &view.code_widget {
        SigningPageCode::CompareOnly(code) => {
            page.raw("<p>Code: <output id=\"compare-code\">");
            page.text(code.as_str());
            page.raw(
                "</output>. Approve only if your notice shows the same code and the same request.</p>\n",
            );
        }
        SigningPageCode::PromptForEntryCode => page.raw(
            "<p><label for=\"entry-code\">Type the code from your notice. Approve only if the notice shows the same request.</label> \
             <input id=\"entry-code\" type=\"text\" autocomplete=\"off\" autocapitalize=\"characters\" spellcheck=\"false\" maxlength=\"16\"></p>\n",
        ),
    }
    page.raw(
        "<p><button id=\"approve\" type=\"button\">Approve with your security key</button></p>\n\
         <p id=\"status\" role=\"status\"></p>\n</main>\n<script>",
    );
    // The script is a constant and is written as it is: its hash is in the
    // policy, so a byte changed on the way would stop it running.
    page.raw(PAGE_SCRIPT);
    page.raw("</script>\n</body>\n</html>\n");

    Ok(respond(200, "text/html; charset=utf-8", page.out, None))
}

/// The reply to the ceremony's `POST`, with the same header set as every other
/// response. The page's script reads only whether the status is a success, so
/// one status stands for every refusal: a wrong code, a bad signature and a
/// malformed body look the same, and the body is fixed text. It echoes nothing.
#[must_use]
pub fn result_response(recorded: bool) -> PageResponse {
    if recorded {
        respond(
            200,
            "text/plain; charset=utf-8",
            "Recorded.\n".to_owned(),
            None,
        )
    } else {
        respond(
            403,
            "text/plain; charset=utf-8",
            "Not recorded.\n".to_owned(),
            None,
        )
    }
}

/// The response for a request [`route`] refused. The body is fixed text; no
/// part of the request is echoed.
#[must_use]
pub fn refusal_response(refusal: RouteRefusal) -> PageResponse {
    match refusal {
        RouteRefusal::NotFound => respond(
            404,
            "text/plain; charset=utf-8",
            "Not found.\n".to_owned(),
            None,
        ),
        RouteRefusal::MethodNotAllowed { allow } => respond(
            405,
            "text/plain; charset=utf-8",
            "Method not allowed.\n".to_owned(),
            Some(allow),
        ),
    }
}

fn respond(status: u16, content_type: &str, body: String, allow: Option<&str>) -> PageResponse {
    let mut headers = vec![
        ("content-type", content_type.to_owned()),
        ("content-security-policy", content_security_policy()),
    ];
    headers.extend(
        SECURITY_HEADERS
            .iter()
            .map(|(name, value)| (*name, (*value).to_owned())),
    );
    if let Some(allow) = allow {
        headers.push(("allow", allow.to_owned()));
    }
    PageResponse {
        status,
        headers,
        body,
    }
}

/// Which ceremony the page says it ran. The page chooses, so this selects a
/// verifier and proves nothing: the signed client data's own `type` must
/// agree, and each verifier refuses the other's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeremonyKind {
    /// The standard assertion: verify with [`crate::verify_assertion`].
    Assertion,
    /// A payment confirmation: verify with
    /// [`crate::verify_payment_assertion`].
    Payment,
}

/// What the page posted: the browser's answer to the ceremony, decoded and
/// bounded, and not yet verified.
#[derive(Clone, PartialEq, Eq)]
pub struct AssertionSubmission {
    /// The challenge the page says it answered.
    pub challenge_id: ChallengeId,
    /// The holding rule the page says it answered for.
    pub rule: RuleId,
    /// Which verifier to use.
    pub ceremony: CeremonyKind,
    /// The credential the browser used.
    pub credential_id: CredentialId,
    /// Raw `authenticatorData`.
    pub authenticator_data: Vec<u8>,
    /// Raw `clientDataJSON`.
    pub client_data_json: Vec<u8>,
    /// Raw signature.
    pub signature: Vec<u8>,
    /// The code the approver typed, in entry mode.
    pub typed_code: Option<String>,
}

impl AssertionSubmission {
    /// The response in the form the verifiers take.
    #[must_use]
    pub fn response(&self) -> AssertionResponse<'_> {
        AssertionResponse {
            credential_id: self.credential_id.as_str(),
            authenticator_data: &self.authenticator_data,
            client_data_json: &self.client_data_json,
            signature: &self.signature,
        }
    }
}

impl std::fmt::Debug for AssertionSubmission {
    /// Names the rule and the ceremony. The typed code is a secret and the
    /// rest is attacker-chosen bytes, so neither is printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AssertionSubmission")
            .field("rule", &self.rule)
            .field("ceremony", &self.ceremony)
            .field(
                "typed_code",
                &self.typed_code.as_ref().map(|_| "<redacted>"),
            )
            .finish_non_exhaustive()
    }
}

/// Why a posted body is not a submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SubmissionError {
    /// The body is longer than [`MAX_SUBMISSION_BYTES`].
    #[error("the body is too large")]
    TooLarge,
    /// The body is not one strict JSON object.
    #[error("the body is not one JSON object")]
    NotAnObject,
    /// A member is missing, is not a string, is not in its canonical
    /// encoding or is outside its size limit.
    #[error("member {0} is missing or malformed")]
    Member(&'static str),
    /// The object has a member this endpoint does not take.
    #[error("the body has a member this endpoint does not take")]
    UnknownMember,
}

/// The values in a body with every member: the object, and a member and a
/// value for each of [`SUBMISSION_MEMBERS`].
const MAX_SUBMISSION_NODES: usize = 17;

const SUBMISSION_MEMBERS: [&str; 8] = [
    "challengeId",
    "rule",
    "ceremony",
    "credentialId",
    "authenticatorData",
    "clientDataJSON",
    "signature",
    "code",
];

/// Reads the body the page posts to the ceremony endpoint.
///
/// The body is one strict JSON object (no duplicate member) with exactly the
/// members the page writes; `code` alone is optional. Binary members are
/// unpadded base64url in its one canonical spelling, each within the size a
/// real response can have. Nothing is verified here: the result goes to
/// [`crate::verify_assertion`] or [`crate::verify_payment_assertion`].
///
/// # Errors
/// [`SubmissionError`] naming the first thing that is wrong.
pub fn parse_submission(body: &[u8]) -> Result<AssertionSubmission, SubmissionError> {
    if body.len() > MAX_SUBMISSION_BYTES {
        return Err(SubmissionError::TooLarge);
    }
    // The object and, for each of its eight members, the member and its
    // value: 17 values. A ninth member is refused here, as it is below.
    let limits = Limits {
        max_bytes: MAX_SUBMISSION_BYTES,
        max_depth: 2,
        max_nodes: MAX_SUBMISSION_NODES,
    };
    let Ok(Value::Object(object)) = parse(body, &limits) else {
        return Err(SubmissionError::NotAnObject);
    };
    if object
        .iter()
        .any(|(name, _)| !SUBMISSION_MEMBERS.contains(&name))
    {
        return Err(SubmissionError::UnknownMember);
    }
    let text = |name: &'static str| {
        object
            .get(name)
            .and_then(Value::as_str)
            .ok_or(SubmissionError::Member(name))
    };
    let bytes = |name: &'static str, max: usize| {
        let decoded =
            b64url_decode_strict(text(name)?).map_err(|_| SubmissionError::Member(name))?;
        if decoded.is_empty() || decoded.len() > max {
            return Err(SubmissionError::Member(name));
        }
        Ok(decoded)
    };

    let challenge_id = <[u8; 32]>::try_from(bytes("challengeId", 32)?)
        .map(ChallengeId::from_bytes)
        .map_err(|_| SubmissionError::Member("challengeId"))?;
    let rule = RuleId::parse(text("rule")?).map_err(|_| SubmissionError::Member("rule"))?;
    let ceremony = match text("ceremony")? {
        "assertion" => CeremonyKind::Assertion,
        "payment" => CeremonyKind::Payment,
        _ => return Err(SubmissionError::Member("ceremony")),
    };
    let credential_id = CredentialId::parse(text("credentialId")?)
        .map_err(|_| SubmissionError::Member("credentialId"))?;
    let authenticator_data = bytes("authenticatorData", MAX_AUTHENTICATOR_DATA_BYTES)?;
    let client_data_json = bytes("clientDataJSON", MAX_CLIENT_DATA_BYTES)?;
    let signature = bytes("signature", MAX_SIGNATURE_BYTES)?;
    let typed_code = match object.get("code") {
        None => None,
        Some(Value::String(code))
            if !code.is_empty()
                && code.len() <= MAX_TYPED_CODE_CHARS
                && code
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b' ') =>
        {
            Some(code.clone())
        }
        Some(_) => return Err(SubmissionError::Member("code")),
    };
    Ok(AssertionSubmission {
        challenge_id,
        rule,
        ceremony,
        credential_id,
        authenticator_data,
        client_data_json,
        signature,
        typed_code,
    })
}

/// Escapes text for HTML element content and for a double-quoted attribute
/// value. These five characters are the only ones that can end either
/// context or start markup or a character reference.
#[must_use]
pub fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// The page under construction. Template text enters through `raw`, and a
/// value enters only through `text` or `attribute`, both of which escape.
#[derive(Default)]
struct Html {
    out: String,
    /// Whether any value written as text holds right-to-left characters.
    right_to_left: bool,
}

impl Html {
    /// Fixed template text.
    fn raw(&mut self, template: &'static str) {
        self.out.push_str(template);
    }

    /// A value as element text.
    fn text(&mut self, value: &str) {
        self.right_to_left |= has_right_to_left(value);
        self.out.push_str(&escape_html(value));
    }

    /// A value as element text, drawn in the order it is stored in. See
    /// "Reading order" in the module documentation.
    fn isolated(&mut self, value: &str) {
        self.raw("<bdo dir=\"ltr\">");
        self.text(value);
        self.raw("</bdo>");
    }

    /// ` name="value"` on the element being opened.
    fn attribute(&mut self, name: &'static str, value: &str) {
        self.out.push(' ');
        self.out.push_str(name);
        self.out.push_str("=\"");
        self.out.push_str(&escape_html(value));
        self.out.push('"');
    }

    /// One row of a description list.
    fn row(&mut self, label: &'static str, value: &str) {
        self.raw("<dt>");
        self.raw(label);
        self.raw("</dt><dd>");
        self.isolated(value);
        self.raw("</dd>\n");
    }

    /// One table cell.
    fn cell(&mut self, value: &str) {
        self.raw("<td>");
        self.isolated(value);
        self.raw("</td>");
    }
}

/// Whether `text` holds a character from a block of right-to-left scripts or
/// their presentation forms. A block is a wider net than the bidirectional
/// classes R, AL and AN, which is the safe way to be wrong for a notice.
fn has_right_to_left(text: &str) -> bool {
    text.chars().any(|c| {
        matches!(
            u32::from(c),
            0x0590..=0x08FF | 0xFB1D..=0xFDFF | 0xFE70..=0xFEFF | 0x10800..=0x10FFF | 0x1E800..=0x1EFFF
        )
    })
}

const fn zone_label(zone: DataZone) -> &'static str {
    match zone {
        DataZone::Zone1 => "Zone 1",
        DataZone::Zone2 => "Zone 2",
        DataZone::Zone3 => "Zone 3",
    }
}

const fn yes_no(flag: bool) -> &'static str {
    if flag { "Yes" } else { "No" }
}

/// Standard base64 with padding, which is the spelling a
/// `Content-Security-Policy` hash source takes.
fn standard_base64(bytes: &[u8]) -> String {
    let mut text: String = b64url_encode(bytes)
        .chars()
        .map(|ch| match ch {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    while !text.len().is_multiple_of(4) {
        text.push('=');
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_node_limit_is_the_object_and_a_member_and_value_for_each_member() {
        assert_eq!(MAX_SUBMISSION_NODES, 1 + 2 * SUBMISSION_MEMBERS.len());
    }

    /// The edges of every block the page treats as right to left: the first
    /// and last code point in it, and the one on each side that is not.
    #[test]
    fn right_to_left_text_is_found_at_the_edges_of_every_block() {
        let blocks: [(u32, u32); 5] = [
            (0x0590, 0x08FF),
            (0xFB1D, 0xFDFF),
            (0xFE70, 0xFEFF),
            (0x10800, 0x10FFF),
            (0x1E800, 0x1EFFF),
        ];
        let flagged = |code: u32| has_right_to_left(&char::from_u32(code).unwrap().to_string());
        for (first, last) in blocks {
            assert!(flagged(first), "{first:#x}");
            assert!(flagged(last), "{last:#x}");
            assert!(!flagged(first - 1), "{:#x}", first - 1);
            assert!(!flagged(last + 1), "{:#x}", last + 1);
        }
        // Letters of the scripts that read the other way are in the blocks.
        for letter in [
            "\u{05D0}", "\u{0627}", "\u{0710}", "\u{07CA}", "\u{FB2A}", "\u{FE8E}",
        ] {
            assert!(has_right_to_left(letter), "{letter:?}");
        }
        // Latin, digits, punctuation, the Latin extensions and other scripts
        // that read left to right are not.
        for plain in [
            "acct_991",
            "0123456789",
            " .,-_",
            "\u{00E9}\u{0141}",
            "\u{0416}\u{03A9}\u{4E2D}",
            "",
        ] {
            assert!(!has_right_to_left(plain), "{plain:?}");
        }
        // One character is enough, wherever it is.
        assert!(has_right_to_left("acct_991 \u{05D0}"));
        assert!(has_right_to_left("\u{05D0} acct_991"));
    }
}
