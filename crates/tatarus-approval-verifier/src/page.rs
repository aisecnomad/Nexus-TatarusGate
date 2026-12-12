//! The signing page: one fixed template (`APR-016`, `APR-026`).
//!
//! The page is rendered on the server from a [`PageModel`] into static HTML
//! with every value escaped, and one script that runs the ceremony. The
//! script and the style are constants; their digests go into the
//! `Content-Security-Policy`, so a script that is not this one does not run on
//! the origin, and nothing on the page can load from anywhere else.

use std::sync::OnceLock;

use tatarus_core::DataZone;
use tatarus_crypto::{b64_encode, sha256};

use crate::wire::{CodeWire, PageModel, PreviewWire, StateWire};

/// The style sheet of the page.
pub const STYLE: &str = r"
:root{color-scheme:light dark;font-family:system-ui,sans-serif;line-height:1.4}
body{margin:0;background:Canvas;color:CanvasText}
main{max-width:52rem;margin:0 auto;padding:1.5rem}
h1{font-size:1.5rem;margin:0 0 .5rem}
h2{font-size:1.1rem;margin:1.5rem 0 .5rem;border-bottom:1px solid GrayText;padding-bottom:.2rem}
dl{display:grid;grid-template-columns:max-content 1fr;gap:.3rem 1rem;margin:0}
dt{font-weight:600}
dd{margin:0;overflow-wrap:anywhere}
code,.code{font-family:ui-monospace,monospace}
table{border-collapse:collapse;width:100%;font-size:.95rem}
th,td{text-align:left;vertical-align:top;padding:.35rem .5rem;border-bottom:1px solid GrayText;overflow-wrap:anywhere}
.code{font-size:2rem;letter-spacing:.3rem;font-weight:700}
.flag{display:inline-block;padding:.1rem .4rem;border:1px solid currentColor;border-radius:.3rem;font-size:.85rem;margin-right:.3rem}
.warn{border-left:.3rem solid #b35900;padding:.5rem .8rem;margin:.5rem 0}
.state{font-weight:600}
button{font:inherit;padding:.5rem 1rem;margin:.3rem .5rem .3rem 0;cursor:pointer}
button:disabled{cursor:not-allowed;opacity:.5}
input{font:inherit;padding:.4rem;letter-spacing:.2rem}
#status{min-height:1.5rem;font-weight:600}
li{margin:.4rem 0}
";

/// The script of the page: the WebAuthn ceremony and nothing else.
pub const SCRIPT: &str = r#"
(function(){
'use strict';
var body=document.body;
var ticket=body.getAttribute('data-ticket');
var rpId=body.getAttribute('data-rp-id');
var minRead=parseInt(body.getAttribute('data-min-read-ms'),10)||3000;
var codeMode=body.getAttribute('data-code-mode');
var status=document.getElementById('status');
function say(text){status.textContent=text;}
function b64uToBytes(s){s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4){s+='=';}var bin=atob(s);var out=new Uint8Array(bin.length);for(var i=0;i<bin.length;i++){out[i]=bin.charCodeAt(i);}return out;}
function bytesToB64u(buf){var bytes=new Uint8Array(buf);var bin='';for(var i=0;i<bytes.length;i++){bin+=String.fromCharCode(bytes[i]);}return btoa(bin).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function post(path,payload){return fetch(path,{method:'POST',credentials:'omit',cache:'no-store',redirect:'error',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}).then(function(r){return r.json().then(function(j){return {ok:r.ok,status:r.status,body:j};},function(){return {ok:false,status:r.status,body:{}};});});}
function decide(rule,decision){
var input=document.getElementById('entry-code');
var code=input?input.value.trim():'';
if(codeMode==='entry'&&!code){say('Type the code from your notice first.');return;}
var base='/t/'+encodeURIComponent(ticket);
say('Asking for a challenge…');
post(base+'/challenge',{rule:rule}).then(function(c){
if(!c.ok){throw new Error('challenge refused ('+(c.body.error||c.status)+')');}
var options={publicKey:{challenge:b64uToBytes(c.body.challenge),rpId:rpId,userVerification:'required',timeout:Math.min(c.body.expires_in_ms,300000)}};
say('Touch your authenticator…');
return navigator.credentials.get(options).then(function(cred){
var r=cred.response;
var payload={rule:rule,decision:decision,challenge_id:c.body.challenge_id,credential_id:cred.id,authenticator_data:bytesToB64u(r.authenticatorData),client_data_json:bytesToB64u(r.clientDataJSON),signature:bytesToB64u(r.signature)};
if(code){payload.entry_code=code;}
return post(base+'/assertions',payload);
});
}).then(function(a){
if(!a.ok){say('Refused: '+(a.body.error||a.status)+'.');return;}
if(a.body.outcome==='approved'){say('Approved. Every rule is satisfied.');}
else if(a.body.outcome==='denied'){say('Denied. The request will not run.');}
else{say('Recorded. '+a.body.unsatisfied_rules+' rule(s) still need an approver.');}
window.setTimeout(function(){window.location.reload();},2000);
}).catch(function(e){say('Not signed: '+e.message);});
}
var buttons=document.querySelectorAll('button[data-rule]');
function enable(){for(var i=0;i<buttons.length;i++){buttons[i].disabled=false;}say('Read the request above, then decide.');}
if(body.getAttribute('data-state')!=='pending'){say('This ticket is '+body.getAttribute('data-state')+'. Nothing can be signed.');}
else if(!window.PublicKeyCredential){say('This browser has no WebAuthn support. Nothing can be signed here.');}
else{say('Read the request. The buttons unlock in '+Math.ceil(minRead/1000)+' seconds.');window.setTimeout(enable,minRead);}
for(var i=0;i<buttons.length;i++){(function(b){b.addEventListener('click',function(){decide(b.getAttribute('data-rule'),b.getAttribute('data-decision'));});})(buttons[i]);}
})();
"#;

/// The `Content-Security-Policy` of every response on the origin: only this
/// page's script and style run, requests go to the origin alone, and the page
/// cannot be framed (`APR-063`).
#[must_use]
pub fn content_security_policy() -> &'static str {
    static CSP: OnceLock<String> = OnceLock::new();
    CSP.get_or_init(|| {
        let script = b64_encode(sha256(SCRIPT.as_bytes()).as_bytes());
        let style = b64_encode(sha256(STYLE.as_bytes()).as_bytes());
        format!(
            "default-src 'none'; script-src 'sha256-{script}'; style-src 'sha256-{style}'; \
             connect-src 'self'; img-src 'none'; font-src 'none'; frame-ancestors 'none'; \
             form-action 'none'; base-uri 'none'; sandbox allow-scripts allow-same-origin"
        )
    })
}

/// Escapes text for an HTML text node or a double-quoted attribute.
#[must_use]
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn state_text(state: StateWire) -> &'static str {
    match state {
        StateWire::Pending => "pending",
        StateWire::Approved => "approved",
        StateWire::Redeemed => "redeemed",
        StateWire::Denied => "denied",
        StateWire::Expired => "expired",
        StateWire::Void => "void",
    }
}

fn zone_text(zone: DataZone) -> String {
    format!("{zone:?}")
}

fn yes_no(flag: bool) -> &'static str {
    if flag { "yes" } else { "no" }
}

/// Renders the signing page for `model`.
#[must_use]
pub fn render_page(model: &PageModel) -> String {
    let mut html = String::with_capacity(8 * 1024);
    let code_mode = match model.code {
        CodeWire::Compare { .. } => "compare",
        CodeWire::Entry => "entry",
    };
    html.push_str("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    html.push_str(
        "<meta name=\"referrer\" content=\"no-referrer\"><title>Approval request</title>",
    );
    html.push_str("<style>");
    html.push_str(STYLE);
    html.push_str("</style></head>\n<body data-ticket=\"");
    html.push_str(&escape(&model.ticket_id));
    html.push_str("\" data-rp-id=\"");
    html.push_str(&escape(&model.rp_id));
    html.push_str("\" data-state=\"");
    html.push_str(state_text(model.state));
    html.push_str("\" data-code-mode=\"");
    html.push_str(code_mode);
    html.push_str("\" data-min-read-ms=\"");
    html.push_str(&model.min_read_ms.to_string());
    html.push_str("\"><main>\n<h1>Approve this call?</h1>\n<p class=\"state\">Ticket state: ");
    html.push_str(state_text(model.state));
    html.push_str("</p>\n<dl><dt>Tool</dt><dd><code>");
    html.push_str(&escape(&model.tool));
    html.push_str("</code></dd><dt>Backend</dt><dd><code>");
    html.push_str(&escape(&model.backend));
    html.push_str("</code></dd><dt>Target</dt><dd><code>");
    html.push_str(&escape(&model.target));
    html.push_str("</code></dd><dt>Ticket</dt><dd><code>");
    html.push_str(&escape(&model.ticket_id));
    html.push_str("</code></dd><dt>Request digest</dt><dd><code>");
    html.push_str(&escape(&model.h));
    html.push_str("</code></dd></dl>\n<h2>Arguments</h2>\n");
    if model.arguments.is_empty() {
        html.push_str("<p>This call has no arguments.</p>\n");
    } else {
        html.push_str(
            "<table><thead><tr><th>Name</th><th>Value</th><th>Refers to</th><th>Source</th><th>Zones</th><th>Flags</th></tr></thead><tbody>\n",
        );
        for argument in &model.arguments {
            html.push_str("<tr><td><code>");
            html.push_str(&escape(&argument.name));
            html.push_str("</code></td><td><code>");
            html.push_str(&escape(&argument.value));
            html.push_str("</code></td><td>");
            html.push_str(&escape(
                argument.record_name.as_deref().unwrap_or("\u{2014}"),
            ));
            html.push_str("</td><td>");
            html.push_str(&escape(&argument.source));
            html.push_str("</td><td>");
            let zones: Vec<String> = argument.zones.iter().copied().map(zone_text).collect();
            html.push_str(&escape(&zones.join(", ")));
            html.push_str("</td><td>");
            if argument.pasted_or_unattested {
                html.push_str("<span class=\"flag\">pasted or unattested</span>");
            }
            html.push_str("</td></tr>\n");
        }
        html.push_str("</tbody></table>\n");
    }
    html.push_str("<h2>Delegation tree</h2>\n<p>Untrusted content taken in: <strong>");
    html.push_str(yes_no(model.taint.untrusted_content));
    html.push_str("</strong>. Sensitive data taken in: <strong>");
    html.push_str(yes_no(model.taint.sensitive_data));
    html.push_str("</strong>.</p>\n");
    if let Some(spend) = &model.cumulative_spend {
        html.push_str("<h2>Cumulative limit</h2>\n<p>Spent so far in this window: ");
        html.push_str(&spend.running_total_minor.to_string());
        html.push_str(" minor units. This call adds ");
        html.push_str(&spend.call_amount_minor.to_string());
        html.push_str(", bringing the total to <strong>");
        html.push_str(&spend.projected_total_minor.to_string());
        html.push_str("</strong> of a ceiling of ");
        html.push_str(&spend.ceiling_minor.to_string());
        html.push_str(".</p>\n");
    }
    html.push_str("<h2>Preview</h2>\n");
    match &model.preview {
        PreviewWire::EnforcedAtCommit { digest, summary } => {
            html.push_str("<p>");
            html.push_str(&escape(summary));
            html.push_str("</p><p>Preview digest <code>");
            html.push_str(&escape(digest));
            html.push_str("</code>. The backend checks this digest when it commits.</p>\n");
        }
        PreviewWire::UnenforcedAfterDispatch {
            digest,
            summary,
            warning,
        } => {
            html.push_str("<p>");
            html.push_str(&escape(summary));
            html.push_str("</p><p>Preview digest <code>");
            html.push_str(&escape(digest));
            html.push_str("</code>.</p><p class=\"warn\">");
            html.push_str(&escape(warning));
            html.push_str("</p>\n");
        }
        PreviewWire::NoLivePreview { disclosure } => {
            html.push_str("<p class=\"warn\">");
            html.push_str(&escape(disclosure));
            html.push_str("</p>\n");
        }
        PreviewWire::NotApplicable => {
            html.push_str("<p>This kind of call takes no preview.</p>\n");
        }
    }
    if let Some(label) = &model.auditor_finding {
        html.push_str("<h2>Auditor</h2>\n<p class=\"warn\">Finding: <code>");
        html.push_str(&escape(label));
        html.push_str("</code></p>\n");
    }
    html.push_str("<h2>Confirmation code</h2>\n");
    match &model.code {
        CodeWire::Compare { code } => {
            html.push_str("<p class=\"code\">");
            html.push_str(&escape(code));
            html.push_str(
                "</p><p>Check that this code matches the one in the notice you received separately. If it does not, deny.</p>\n",
            );
        }
        CodeWire::Entry => {
            html.push_str(
                "<p><label>Type the code from the notice you received separately: <input id=\"entry-code\" autocomplete=\"off\" autocapitalize=\"characters\" spellcheck=\"false\" maxlength=\"12\" inputmode=\"text\"></label></p>\n",
            );
        }
    }
    html.push_str("<h2>Approvals</h2>\n<ul>\n");
    for hold in &model.holds {
        html.push_str("<li>Rule <code>");
        html.push_str(&escape(&hold.rule));
        html.push_str("</code>: ");
        html.push_str(&escape(&hold.approvers));
        html.push_str(". Recorded ");
        html.push_str(&hold.recorded.to_string());
        html.push_str(" of ");
        html.push_str(&hold.required.to_string());
        html.push_str(".<br>");
        if model.state == StateWire::Pending {
            html.push_str("<button type=\"button\" data-rule=\"");
            html.push_str(&escape(&hold.rule));
            html.push_str("\" data-decision=\"approve\" disabled>Approve</button>");
            html.push_str("<button type=\"button\" data-rule=\"");
            html.push_str(&escape(&hold.rule));
            html.push_str("\" data-decision=\"deny\" disabled>Deny</button>");
        }
        html.push_str("</li>\n");
    }
    html.push_str("</ul>\n<p id=\"status\" role=\"status\" aria-live=\"polite\"></p>\n");
    if model.sanitized_chars > 0 || model.truncated_fields > 0 {
        html.push_str("<p class=\"warn\">Some values were shortened or had control characters removed before display. If anything looks wrong, deny.</p>\n");
    }
    html.push_str("</main>\n<script>");
    html.push_str(SCRIPT);
    html.push_str("</script>\n</body></html>\n");
    html
}

/// The page for a ticket the desk does not know.
#[must_use]
pub fn render_not_found() -> String {
    let mut html = String::with_capacity(1024);
    html.push_str("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\"><title>Approval request</title><style>");
    html.push_str(STYLE);
    html.push_str("</style></head><body><main><h1>No such approval request</h1><p>This link does not name a request this service holds. The request may have ended, or the link may be wrong. Nothing here can be signed.</p></main></body></html>\n");
    html
}
