//! One-shot signing protocol for the isolated engineering pilot.
//! The supervisor relays browser data, never approval or identity decisions.
//! The embedding process owns the timeout and both pinned mTLS peers.

mod control;

use super::{
    ApprovalHost, ExchangeSource, adapters::ApprovalAdaptersConfig, annotation::AnnotationAdmission,
};
use anyhow::{Result, bail, ensure};
use control::Control;
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;
use tatarus_approval::{
    AssertionResponse, ExclusionContext, PreviewBanner, SigningPageCode, TicketProgress,
    verifier::Page,
};
use tatarus_crypto::b64url_decode_strict;
use tatarus_net::Client;
use tokio::net::UnixStream;
use zeroize::Zeroizing;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Open {
    origin: String,
    session: String,
    proof: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submit {
    origin: String,
    session: String,
    credential_id: String,
    authenticator_data: String,
    client_data_json: String,
    signature: String,
}

/// One authenticated local connection, consumed by one confirmation.
pub struct Supervisor(Control, Open);

impl Supervisor {
    /// Check the euid and directory permissions before starting the issuer.
    ///
    /// # Errors
    /// Refuses links, foreign owners and group or public permissions.
    pub fn check_directory(dir: &Path) -> Result<()> {
        control::private_directory(dir, rustix::process::geteuid().as_raw())?;
        Ok(())
    }

    /// Accept one connection in a private directory and read its opening frame.
    ///
    /// # Errors
    /// Refuses an existing socket, wrong peer or malformed opening frame.
    pub async fn accept(dir: &Path) -> Result<Self> {
        let mut control = Control::accept(dir).await?;
        let open = control.receive().await?;
        Ok(Self(control, open))
    }

    /// Use an already connected Unix socket from a trusted launcher.
    ///
    /// # Errors
    /// Refuses foreign peer credentials and malformed opening frames.
    pub async fn from_stream(stream: UnixStream) -> Result<Self> {
        let mut control = Control::checked(stream)?;
        let open = control.receive().await?;
        Ok(Self(control, open))
    }

    /// Confirm the independently admitted annotation and stage the exact
    /// transaction in the co-hosted services. The caller must discard both
    /// services on timeout, refusal or loss of the final acknowledgement.
    ///
    /// # Errors
    /// Any unavailable authority, unsafe display, failed delivery, invalid
    /// assertion, refused handoff or transport failure ends the ceremony.
    pub async fn confirm<X: ExchangeSource>(
        self,
        mut host: ApprovalHost<X>,
        admission: &AnnotationAdmission,
        preview: &[u8],
        adapters: ApprovalAdaptersConfig,
        client: Client,
    ) -> Result<()> {
        let Self(mut control, open) = self;
        let clock = host.clock.clone();
        let rp = &host.rp;
        ensure!(
            adapters.session.origin == rp.origin()
                && adapters.session.rp_id == rp.rp_id()
                && &adapters.session.tenant == admission.tenant(),
            "inconsistent signing authority"
        );
        let (auth, mut notifier) = adapters.build(client, clock.clone())?;
        let session = Zeroizing::new(open.session);
        let proof = Zeroizing::new(open.proof);
        let login = auth.authenticate(&open.origin, &session).await?;
        let (registered, rule) = host.register_annotation(admission, preview, (*proof).clone())?;
        let id = registered.ticket_id;
        // SelfUser alone is eligible. There are no group rules, linked trees
        // or delegated actors. Recheck active status at the IdP on both actions.
        let (mut host, page, id) = tokio::task::spawn_blocking(move || {
            let page = host.open(
                &id,
                login.login(),
                &ExclusionContext::default(),
                &rule,
                None,
                &mut notifier,
            )?;
            Ok::<_, anyhow::Error>((host, page, id))
        })
        .await??;
        control.send(&signing_page(&page)?).await?;
        let response: Submit = control.receive().await?;
        let session = Zeroizing::new(response.session);
        let login = auth.authenticate(&response.origin, &session).await?;
        ensure!(
            admission.current(clock.now()),
            "annotation authority expired"
        );
        let credential_id = response.credential_id;
        let authenticator_data = b64url_decode_strict(&response.authenticator_data)?;
        let client_data_json = b64url_decode_strict(&response.client_data_json)?;
        let signature = b64url_decode_strict(&response.signature)?;
        let challenge_id = page.challenge_id;
        let progress = tokio::task::spawn_blocking(move || {
            let assertion = AssertionResponse {
                credential_id: &credential_id,
                authenticator_data: &authenticator_data,
                client_data_json: &client_data_json,
                signature: &signature,
            };
            host.submit(
                &id,
                login.login(),
                &ExclusionContext::default(),
                challenge_id,
                &assertion,
                None,
                None,
            )
        })
        .await??;
        ensure!(
            progress == TicketProgress::AllRulesApproved && admission.current(clock.now()),
            "annotation confirmation incomplete or expired"
        );
        control.send(&json!({"approved": true})).await
    }
}

fn signing_page(page: &Page) -> Result<Value> {
    let view = &page.view;
    ensure!(
        page.payment.is_none()
            && view.total_truncated_fields == 0
            && view.total_sanitized_chars == 0,
        "annotation cannot be displayed exactly"
    );
    let SigningPageCode::CompareOnly(code) = &view.code_widget else {
        bail!("only independent comparison is supported");
    };
    let PreviewBanner::EnforcedAtCommit { digest, summary } = &view.preview else {
        bail!("missing commit-time preview");
    };
    let args: Vec<_> = view
        .arguments
        .iter()
        .map(|arg| {
            json!({
                "name": arg.name.as_str(), "canonical_value": arg.canonical_value.as_str(),
                "source_label": arg.source_label.as_str(), "zones": arg.zones,
                "pasted_or_unattested": arg.pasted_or_unattested,
            })
        })
        .collect();
    Ok(json!({
        "ticket_id": view.ticket_id, "h": view.h_prefixed, "challenge": page.challenge,
        "credentials": page.credentials.iter().map(|id| id.as_str()).collect::<Vec<_>>(),
        "tool": view.tool.as_str(), "backend": view.backend.as_str(), "target": view.target.as_str(),
        "scopes": view.scopes.iter().map(|scope| scope.as_str()).collect::<Vec<_>>(),
        "arguments": args, "compare_code": code.as_str(),
        "preview": {"digest": digest.to_prefixed(), "summary": summary.as_str(), "enforced_at_commit": true},
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn supervisor_cannot_supply_approval_or_identity_facts() {
        for field in [
            "person",
            "tenant",
            "active",
            "approved",
            "rule",
            "recipient",
            "preview",
        ] {
            let mut frame =
                json!({"origin": "https://example.org", "session": "opaque", "proof": "signed"});
            frame[field] = json!(true);
            assert!(serde_json::from_value::<Open>(frame).is_err());
        }
        assert!(serde_json::from_value::<Submit>(json!({"approved": true})).is_err());
    }
}
