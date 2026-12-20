//! The signing page and the enrolment page: two fixed templates (`APR-016`,
//! `APR-026`, `APR-017`).
//!
//! Each page is rendered on the server from its model into static HTML with
//! every value escaped, and one script that runs its ceremony. The two scripts
//! and the style are constants; their digests go into the
//! `Content-Security-Policy`, so a script that is not one of these does not
//! run on the origin, and nothing on either page can load from anywhere else.
//!
//! For a payment ticket the signing page's script asks the browser for its own
//! confirmation (Secure Payment Confirmation through the Payment Request
//! API, `APR-069`, `APR-077`), so the payee and the amount are shown by the
//! browser and signed into the client data. If the browser cannot confirm
//! the payment, the page stops before requesting a plain signature.
//!
//! A denial on a payment ticket goes through the same confirmation: the desk
//! refuses a plain assertion on such a ticket for either decision, and the
//! library binds the ticket's payment data into a denial as into an approval.
//! The dialog's wording is the browser's; the signed challenge carries the
//! decision, so the page tells the approver that confirming after Deny signs
//! the denial.

use std::sync::OnceLock;

use tatarus_core::DataZone;
use tatarus_crypto::{b64_encode, sha256};

use crate::enrol::{EnrolPageModel, EnrolmentState};
use crate::wire::{CodeWire, PageModel, PreviewWire, StateWire};

/// The instrument icon the browser's payment dialog fetches from this origin,
/// at [`crate::local::SPC_INSTRUMENT_ICON_PATH`]: a 16 by 16 PNG of one
/// colour. The library binds its URL into the signed payment data; the
/// picture itself carries no meaning.
pub const SPC_INSTRUMENT_ICON: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x10, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0xf3, 0xff,
    0x61, 0x00, 0x00, 0x00, 0x19, 0x49, 0x44, 0x41, 0x54, 0x78, 0xda, 0x63, 0x90, 0xf7, 0xeb, 0xf9,
    0x4f, 0x09, 0x66, 0x18, 0x35, 0x60, 0xd4, 0x80, 0x51, 0x03, 0x86, 0x8b, 0x01, 0x00, 0x90, 0xf2,
    0xf8, 0x10, 0x29, 0xe2, 0x07, 0x97, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42,
    0x60, 0x82,
];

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

/// The script of the signing page: the WebAuthn ceremony, through the
/// browser's own payment confirmation where the ticket is a payment, and
/// nothing else.
pub const SCRIPT: &str = r#"
(function(){
'use strict';
var body=document.body;
var ticket=body.getAttribute('data-ticket');
var rpId=body.getAttribute('data-rp-id');
var minRead=parseInt(body.getAttribute('data-min-read-ms'),10)||3000;
var codeMode=body.getAttribute('data-code-mode');
var payee=body.getAttribute('data-payee');
var status=document.getElementById('status');
function say(text){status.textContent=text;}
function b64uToBytes(s){s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4){s+='=';}var bin=atob(s);var out=new Uint8Array(bin.length);for(var i=0;i<bin.length;i++){out[i]=bin.charCodeAt(i);}return out;}
function bytesToB64u(buf){var bytes=new Uint8Array(buf);var bin='';for(var i=0;i<bytes.length;i++){bin+=String.fromCharCode(bytes[i]);}return btoa(bin).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function post(path,payload){return fetch(path,{method:'POST',credentials:'omit',cache:'no-store',redirect:'error',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}).then(function(r){return r.json().then(function(j){return {ok:r.ok,status:r.status,body:j};},function(){return {ok:false,status:r.status,body:{}};});});}
function paymentRequest(c){
if(!window.PaymentRequest){return null;}
var ids=(body.getAttribute('data-credential-ids')||'').split(' ').filter(function(x){return x;}).map(b64uToBytes);
var data={challenge:b64uToBytes(c.body.challenge),rpId:rpId,credentialIds:ids,payeeName:payee,instrument:{displayName:body.getAttribute('data-instrument'),icon:body.getAttribute('data-instrument-icon')},timeout:Math.min(c.body.expires_in_ms,300000)};
var total={label:body.getAttribute('data-instrument'),amount:{currency:body.getAttribute('data-currency'),value:body.getAttribute('data-amount')}};
try{return new PaymentRequest([{supportedMethods:'secure-payment-confirmation',data:data}],{total:total});}catch(e){return null;}
}
function plainAssertion(c){
var options={publicKey:{challenge:b64uToBytes(c.body.challenge),rpId:rpId,userVerification:'required',timeout:Math.min(c.body.expires_in_ms,300000)}};
say('Touch your authenticator…');
return navigator.credentials.get(options).then(function(cred){return {cred:cred,spc:false};});
}
function unsupportedPayment(c){
if(c.body.decision==='deny'){throw new Error('This browser cannot sign for a payment ticket, so it cannot record a denial either. If no one approves the ticket, it expires and the payment does not run. To deny now, open this link in a browser that supports Secure Payment Confirmation.');}
throw new Error('Open this link in a browser that supports Secure Payment Confirmation.');
}
function assertion(c){
if(!payee){return plainAssertion(c);}
var request=paymentRequest(c);
if(!request){return unsupportedPayment(c);}
return request.canMakePayment().then(function(offered){
if(!offered){return unsupportedPayment(c);}
// A payment ticket takes the browser's confirmation for either decision. The
// signed challenge, not the dialog's wording, carries the decision.
say(c.body.decision==='deny'?'Your browser shows its payment dialog. Confirming there signs your denial; the payment will not run.':'Confirm the payee and the amount in your browser…');
return request.show().then(function(response){
var cred=response.details;
// The dialog collected an assertion. Only a later dispatch can settle the payment.
return response.complete('unknown').then(function(){return {cred:cred,spc:true};});
});
},function(){return unsupportedPayment(c);});
}
function decide(rule,decision){
var input=document.getElementById('entry-code');
var code=input?input.value.trim():'';
if(codeMode==='entry'&&!code){say('Type the code from your notice first.');return;}
var base='/t/'+encodeURIComponent(ticket);
say('Asking for a challenge…');
post(base+'/challenge',{rule:rule,decision:decision}).then(function(c){
if(!c.ok){throw new Error('challenge refused ('+(c.body.error||c.status)+')');}
if(c.body.decision!==decision){throw new Error('challenge refused (decision_mismatch)');}
return assertion(c).then(function(got){
var r=got.cred.response;
var payload={rule:rule,decision:decision,challenge_id:c.body.challenge_id,credential_id:got.cred.id,authenticator_data:bytesToB64u(r.authenticatorData),client_data_json:bytesToB64u(r.clientDataJSON),signature:bytesToB64u(r.signature),spc_used:got.spc};
if(code){payload.entry_code=code;}
return post(base+'/assertions',payload);
});
}).then(function(a){
if(!a.ok){
if(a.body.error==='payment_confirmation_required'){say('Refused: this payment needs the browser\'s own confirmation, which this browser does not offer. Open the link in a browser that supports Secure Payment Confirmation.');}
else{say('Refused: '+(a.body.error||a.status)+'.');}
return;}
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

/// The script of the enrolment page: the WebAuthn registration ceremony and
/// nothing else (`APR-017`). It asks for ES256 only, user verification, and
/// no attestation statement; a `packed` self-attestation the authenticator
/// returns anyway is accepted by the desk.
pub const ENROL_SCRIPT: &str = r#"
(function(){
'use strict';
var body=document.body;
var session=body.getAttribute('data-session');
var status=document.getElementById('status');
var button=document.getElementById('enrol');
function say(text){status.textContent=text;}
function b64uToBytes(s){s=s.replace(/-/g,'+').replace(/_/g,'/');while(s.length%4){s+='=';}var bin=atob(s);var out=new Uint8Array(bin.length);for(var i=0;i<bin.length;i++){out[i]=bin.charCodeAt(i);}return out;}
function bytesToB64u(buf){var bytes=new Uint8Array(buf);var bin='';for(var i=0;i<bytes.length;i++){bin+=String.fromCharCode(bytes[i]);}return btoa(bin).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function post(path,payload){return fetch(path,{method:'POST',credentials:'omit',cache:'no-store',redirect:'error',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}).then(function(r){return r.json().then(function(j){return {ok:r.ok,status:r.status,body:j};},function(){return {ok:false,status:r.status,body:{}};});});}
function enrol(){
button.disabled=true;
var base='/enrol/'+encodeURIComponent(session);
say('Asking for a challenge…');
post(base+'/challenge',{}).then(function(c){
if(!c.ok){throw new Error('challenge refused ('+(c.body.error||c.status)+')');}
var options={publicKey:{challenge:b64uToBytes(c.body.challenge),rp:{id:c.body.rp_id,name:c.body.rp_name},user:{id:b64uToBytes(c.body.user_id),name:c.body.user_name,displayName:c.body.user_display_name},pubKeyCredParams:c.body.algorithms.map(function(a){return {type:'public-key',alg:a};}),authenticatorSelection:{userVerification:'required',residentKey:'required',requireResidentKey:true},attestation:'none',timeout:Math.min(c.body.expires_in_ms,300000)}};
say('Touch your authenticator…');
return navigator.credentials.create(options).then(function(cred){
var r=cred.response;
return post(base+'/attestation',{credential_id:cred.id,attestation_object:bytesToB64u(r.attestationObject),client_data_json:bytesToB64u(r.clientDataJSON)});
});
}).then(function(a){
if(!a.ok){say('Refused: '+(a.body.error||a.status)+'.');button.disabled=false;return;}
say('Enrolled. Document digest '+a.body.document_sha256+'. Two administrators must now record the key in the Registry; until they do, it approves nothing.');
}).catch(function(e){say('Not enrolled: '+e.message);button.disabled=false;});
}
var state=body.getAttribute('data-state');
if(state!=='open'&&state!=='challenged'){say('This enrolment session is '+state+'. Nothing can be enrolled.');}
else if(!window.PublicKeyCredential){say('This browser has no WebAuthn support. Nothing can be enrolled here.');}
else{button.disabled=false;say('Press the button, then touch your authenticator.');}
button.addEventListener('click',enrol);
})();
"#;

/// The `Content-Security-Policy` of every response on the origin: only the
/// two pages' scripts and their style run, requests go to the origin alone,
/// and the pages cannot be framed (`APR-063`).
#[must_use]
pub fn content_security_policy() -> &'static str {
    static CSP: OnceLock<String> = OnceLock::new();
    CSP.get_or_init(|| {
        let script = b64_encode(sha256(SCRIPT.as_bytes()).as_bytes());
        let enrol = b64_encode(sha256(ENROL_SCRIPT.as_bytes()).as_bytes());
        let style = b64_encode(sha256(STYLE.as_bytes()).as_bytes());
        format!(
            "default-src 'none'; script-src 'sha256-{script}' 'sha256-{enrol}'; \
             style-src 'sha256-{style}'; connect-src 'self'; img-src 'none'; font-src 'none'; \
             frame-ancestors 'none'; form-action 'none'; base-uri 'none'; \
             sandbox allow-scripts allow-same-origin"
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

/// The exact scope set bound into `H` (ADR 0012). Each name is escaped, in the
/// sorted order the desk stored, so the page shows the set the signature
/// authorises.
fn push_scopes(html: &mut String, scopes: &[String]) {
    html.push_str("<dt>Scopes</dt><dd>");
    let mut first = true;
    for scope in scopes {
        if !first {
            html.push(' ');
        }
        first = false;
        html.push_str("<code>");
        html.push_str(&escape(scope));
        html.push_str("</code>");
    }
    html.push_str("</dd>");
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
    if let Some(payment) = &model.payment {
        html.push_str("\" data-payee=\"");
        html.push_str(&escape(&payment.payee));
        html.push_str("\" data-amount=\"");
        html.push_str(&escape(&payment.amount));
        html.push_str("\" data-currency=\"");
        html.push_str(&escape(&payment.currency));
        html.push_str("\" data-instrument=\"");
        html.push_str(&escape(&payment.instrument));
        html.push_str("\" data-instrument-icon=\"");
        html.push_str(&escape(&payment.instrument_icon));
        html.push_str("\" data-credential-ids=\"");
        html.push_str(&escape(&payment.credential_ids.join(" ")));
    }
    html.push_str("\"><main>\n<h1>Approve this call?</h1>\n<p class=\"state\">Ticket state: ");
    html.push_str(state_text(model.state));
    html.push_str("</p>\n<dl><dt>Tool</dt><dd><code>");
    html.push_str(&escape(&model.tool));
    html.push_str("</code></dd><dt>Backend</dt><dd><code>");
    html.push_str(&escape(&model.backend));
    html.push_str("</code></dd><dt>Target</dt><dd><code>");
    html.push_str(&escape(&model.target));
    html.push_str("</code></dd>");
    push_scopes(&mut html, &model.scopes);
    html.push_str("<dt>Ticket</dt><dd><code>");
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
    if let Some(payment) = &model.payment {
        html.push_str("<h2>Payment</h2>\n<dl><dt>Payee</dt><dd><code>");
        html.push_str(&escape(&payment.payee));
        html.push_str("</code></dd><dt>Amount</dt><dd>");
        html.push_str(&escape(&payment.amount));
        html.push(' ');
        html.push_str(&escape(&payment.currency));
        html.push_str("</dd><dt>Instrument</dt><dd>");
        html.push_str(&escape(&payment.instrument));
        html.push_str(
            "</dd></dl>\n<p>Your browser's own confirmation shows the payee and the amount again and signs them. Approve there only if they match the notice you received separately. Deny uses the same dialog: confirming it after pressing Deny signs your denial, and the payment does not run.</p>\n",
        );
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

fn enrol_state_text(state: EnrolmentState) -> &'static str {
    match state {
        EnrolmentState::Open => "open",
        EnrolmentState::Challenged => "challenged",
        EnrolmentState::Attested => "attested",
        EnrolmentState::Expired => "expired",
        EnrolmentState::Void => "void",
    }
}

/// Renders the enrolment page for `model` (`APR-017`).
#[must_use]
pub fn render_enrol_page(model: &EnrolPageModel) -> String {
    let mut html = String::with_capacity(4 * 1024);
    html.push_str("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">");
    html.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    html.push_str(
        "<meta name=\"referrer\" content=\"no-referrer\"><title>Enrol an authenticator</title>",
    );
    html.push_str("<style>");
    html.push_str(STYLE);
    html.push_str("</style></head>\n<body data-session=\"");
    html.push_str(&escape(&model.session));
    html.push_str("\" data-rp-id=\"");
    html.push_str(&escape(&model.rp_id));
    html.push_str("\" data-state=\"");
    html.push_str(enrol_state_text(model.state));
    html.push_str("\"><main>\n<h1>Enrol an authenticator</h1>\n<p class=\"state\">Session state: ");
    html.push_str(enrol_state_text(model.state));
    html.push_str("</p>\n<dl><dt>Person</dt><dd><code>");
    html.push_str(&escape(&model.person));
    html.push_str("</code></dd><dt>Relying party</dt><dd><code>");
    html.push_str(&escape(&model.rp_id));
    html.push_str("</code></dd><dt>Session ends in</dt><dd>");
    html.push_str(&model.expires_in_ms.div_ceil(60_000).to_string());
    html.push_str(
        " minute(s)</dd></dl>\n<p>Your authenticator creates a key for this origin and keeps the private half on the device. Only the public key leaves it. Two administrators must then record that key in the Registry; until they do, it approves nothing.</p>\n",
    );
    html.push_str(
        "<p><button type=\"button\" id=\"enrol\" disabled>Enrol this authenticator</button></p>\n",
    );
    html.push_str("<p id=\"status\" role=\"status\" aria-live=\"polite\"></p>\n");
    html.push_str("</main>\n<script>");
    html.push_str(ENROL_SCRIPT);
    html.push_str("</script>\n</body></html>\n");
    html
}

/// The page for an enrolment session the desk does not know.
#[must_use]
pub fn render_enrol_not_found() -> String {
    let mut html = String::with_capacity(1024);
    html.push_str("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\"><title>Enrol an authenticator</title><style>");
    html.push_str(STYLE);
    html.push_str("</style></head><body><main><h1>No such enrolment session</h1><p>This link does not name an enrolment this service holds. The session may have ended, or the link may be wrong. Nothing here can be enrolled.</p></main></body></html>\n");
    html
}

#[cfg(test)]
mod tests {
    use super::{CodeWire, PageModel, PreviewWire, SCRIPT, StateWire, render_page};
    use crate::wire::{HoldWire, PaymentWire};
    use tatarus_core::TaintFlags;

    fn page(scopes: Vec<String>) -> PageModel {
        PageModel {
            ticket_id: "apr-11111111-1111-4111-8111-111111111111".to_owned(),
            h: "sha256:ab".to_owned(),
            rp_id: "approve.example".to_owned(),
            state: StateWire::Pending,
            backend: "ledger".to_owned(),
            tool: "transfer_funds".to_owned(),
            target: "https://mcp.example/ledger".to_owned(),
            scopes,
            arguments: Vec::new(),
            taint: TaintFlags::CLEAN,
            cumulative_spend: None,
            preview: PreviewWire::NotApplicable,
            auditor_finding: None,
            code: CodeWire::Compare {
                code: "ABCD2345".to_owned(),
            },
            holds: Vec::new(),
            min_read_ms: 3_000,
            challenge_ttl_ms: 60_000,
            sanitized_chars: 0,
            truncated_fields: 0,
            payment: None,
        }
    }

    #[test]
    fn the_signing_page_escapes_each_bound_scope() {
        let hostile = "ledger<script>&\"'";
        let html = render_page(&page(vec![hostile.to_owned(), "ledger:read".to_owned()]));
        assert!(html.contains(
            "<dt>Scopes</dt><dd><code>ledger&lt;script&gt;&amp;&quot;&#39;</code> <code>ledger:read</code></dd>"
        ));
        assert!(
            !html.contains(hostile),
            "a scope must not be interpolated raw"
        );
        let empty = render_page(&page(Vec::new()));
        assert!(empty.contains("<dt>Scopes</dt><dd></dd>"));
    }

    /// A payment ticket takes the browser's confirmation for a denial as for an
    /// approval, because the desk refuses a plain assertion on it for either
    /// decision. The page must not fall back to a plain signature to deny; it
    /// tells the approver that the payment dialog signs the denial instead.
    #[test]
    fn a_denial_on_a_payment_ticket_keeps_the_browser_confirmation_and_says_what_it_signs() {
        // The only plain-assertion branch is the one for a ticket without a payee:
        // the decision does not select the ceremony.
        assert_eq!(SCRIPT.matches("return plainAssertion(c)").count(), 1);
        assert!(SCRIPT.contains("if(!payee){return plainAssertion(c);}"));
        assert!(!SCRIPT.contains("decision==='deny'){return plainAssertion"));
        assert!(!SCRIPT.contains("decision==='deny'?plainAssertion"));
        // The status and the refusal for a denial say what the dialog signs, and
        // that an unsigned ticket never runs.
        assert!(SCRIPT.contains(
            "say(c.body.decision==='deny'?'Your browser shows its payment dialog. Confirming there signs your denial; the payment will not run.':'Confirm the payee and the amount in your browser…');"
        ));
        assert!(SCRIPT.contains("function unsupportedPayment(c){\nif(c.body.decision==='deny')"));
        assert!(
            SCRIPT.contains(
                "If no one approves the ticket, it expires and the payment does not run."
            )
        );
        assert!(!SCRIPT.contains("unsupportedPayment()"));

        let mut model = page(vec!["ledger:transfer".to_owned()]);
        model.holds = vec![HoldWire {
            rule: "finance::grp".to_owned(),
            approvers: "finance-approvers".to_owned(),
            required: 1,
            recorded: 0,
        }];
        model.payment = Some(PaymentWire {
            payee: "acct_991".to_owned(),
            amount: "2500.00".to_owned(),
            currency: "USD".to_owned(),
            instrument: "Treasury 0001".to_owned(),
            instrument_icon: "https://approve.example/spc-instrument.png".to_owned(),
            credential_ids: vec!["Y3JlZA".to_owned()],
        });
        let html = render_page(&model);
        assert!(html.contains(r#" data-decision="deny" disabled>Deny</button>"#));
        assert!(html.contains(
            "Deny uses the same dialog: confirming it after pressing Deny signs your denial, and the payment does not run."
        ));
        // A plain ticket shows no payment explanation at all.
        let plain = render_page(&page(Vec::new()));
        assert!(!plain.contains("Deny uses the same dialog"));
    }
}
