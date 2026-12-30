//! Replay the two decisions of the disposable Release 1a installation.
//!
//! The processor records digests, never arbitrary policy inputs. The only
//! supported corpus has two fixed, public documents. Reconstruct both and
//! require byte identity via their independently observed SHA-256 digests.

use std::{collections::BTreeSet, path::PathBuf};

use anyhow::{Context as _, Result, bail, ensure};
use clap::{Args, Subcommand};
use serde::Deserialize;
use serde_json::{Value, json};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, ScopeName, Sha256Digest, SpiffeId, Subject, TaintView, ToolName, TrustTier,
};
use tatarus_crypto::sha256;
use tatarus_pap::{
    BundleSignError, FloorCheck, FloorPublication, PolicyBundleKind, ProofError, TeamInventory,
    verify_policy_bundle_envelope,
};
use tatarus_policy::{
    CallContext, DecisionInput, GrantContext, PolicyAction, Principal, RELEASE_1A_FLOOR as FLOOR,
    Tool, VerifiedApprovals,
};
use tatarus_revocation_state::local_file;

use super::{load_trust_roots, read_envelope, resolve_time};
use crate::{read_json, signing_key, write_new};

#[derive(Args)]
pub(crate) struct Options {
    #[arg(long)]
    trust_roots: PathBuf,
    #[arg(long)]
    trust_roots_digest: String,
    /// Installed version 1 signed envelope, verified against the processor.
    #[arg(long)]
    current: PathBuf,
    #[arg(long)]
    current_digest: String,
    /// The two tool-list observations with the transaction identifier removed.
    #[arg(long)]
    corpus: PathBuf,
    /// SHA-256 of the canonical JSON corpus.
    #[arg(long)]
    corpus_digest: String,
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Verify the controls, prove the unchanged floor and sign a proposal.
    Propose {
        #[arg(long)]
        signer_key: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Recompute the same proofs and require a different enrolled signer.
    Cosign {
        #[arg(long)]
        proposal: PathBuf,
        #[arg(long)]
        signer_key: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Recheck both signatures and all four controls without either key.
    Review {
        #[arg(long)]
        successor: PathBuf,
    },
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    input_sha256: Sha256Digest,
    decision: String,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    get_record: Observation,
    annotate_record: Observation,
}

fn listing(write: bool) -> Result<DecisionInput> {
    let tier = TrustTier::new(1).map_err(anyhow::Error::msg)?;
    let (name, effect, classes) = if write {
        (
            "annotate_record",
            Effect::Additive,
            vec![ActionClass::InternalRecord, ActionClass::CodeExecution],
        )
    } else {
        (
            "get_record",
            Effect::ReadOnly,
            vec![ActionClass::InternalRecord],
        )
    };
    Ok(DecisionInput {
        dispatch: None,
        principal: Principal {
            id: SpiffeId::parse("spiffe://drill.example/ns/finance/sa/refund-agent")?,
            entry: BackendName::parse("refund-agent")?,
            trust_tier: tier,
            autonomy_level: AutonomyLevel::L3,
        },
        action: PolicyAction::ToolsList,
        resource: Tool {
            namespace: Namespace::parse("finance")?,
            backend: BackendName::parse("records-connector")?,
            name: ToolName::parse(name)?,
            classes: ActionClasses::from_recorded(Some(&classes)),
            effect,
            server_trust_tier: tier,
            agentic: false,
        },
        context: CallContext {
            sub: Subject::parse("spiffe://drill.example/ns/finance/sa/scheduler")?,
            scope: BTreeSet::from([ScopeName::parse("a2a:invoke")?]),
            tree: TaintView::Unknown,
            input: json!({}),
            arg_zones: json!({}),
            task_grant: GrantContext::default(),
            record_in_task_scope: false,
            mode: EnforcementMode::Gateway,
            high_assurance: false,
            hops_left: 2,
            key_custody: KeyCustody::Evaluation,
            approved_rules: VerifiedApprovals::none(),
        },
    })
}

impl Corpus {
    fn replay(&self) -> Result<[DecisionInput; 2]> {
        let inputs = [listing(false)?, listing(true)?];
        for ((observation, expected), input) in
            [(&self.get_record, "allow"), (&self.annotate_record, "deny")]
                .into_iter()
                .zip(&inputs)
        {
            ensure!(
                observation.decision == expected
                    && observation.input_sha256
                        == sha256(
                            &input
                                .canonical_document()
                                .context("non-canonical recording")?
                        ),
                "recorded decision differs from the commissioned input"
            );
        }
        Ok(inputs)
    }
}

fn replace_once(source: &str, previous: &str, next: &str) -> Result<String> {
    ensure!(
        source.matches(previous).count() == 1,
        "review publication cases for this floor"
    );
    Ok(source.replace(previous, next))
}

fn controls(request: &FloorPublication<'_>) -> Result<Value> {
    // This recording has three simultaneous forbids. Removing only one would
    // leave the decision unchanged. Boundary probes never belong to finance.
    let mut corpus = FLOOR.to_owned();
    for expression in [
        r#"resource.classes.contains("code_execution")"#,
        r#"resource.high_impact && context.key_custody != "hardware""#,
        "resource.high_impact && !context.high_assurance",
    ] {
        corpus = replace_once(
            &corpus,
            expression,
            &format!(r#"{expression} && principal.namespace != "finance""#),
        )?;
    }
    let mode = r#"context.mode != "gateway""#;
    let mut cases = serde_json::Map::new();
    for (name, floor, expected) in [
        (
            "weaker_probe",
            replace_once(FLOOR, "!context.high_assurance", "false")?,
            FloorCheck::Probe,
        ),
        ("weaker_corpus", corpus, FloorCheck::RecordedInput),
        (
            "weaker_structure",
            replace_once(
                FLOOR,
                mode,
                &format!(r#"{mode} && principal.namespace != "support""#),
            )?,
            FloorCheck::Subsumption,
        ),
    ] {
        let candidate = FloorPublication {
            floor_cedar: &floor,
            ..*request
        };
        let Err(BundleSignError::Proof(ProofError::FloorMonotonicityViolation(witness))) =
            candidate.check()
        else {
            bail!("missing monotonicity refusal for {name}");
        };
        ensure!(witness.found_by == expected, "wrong reason for {name}");
        cases.insert(
            name.to_owned(),
            json!({
                "candidate_sha256": sha256(floor.as_bytes()),
                "refused_by": witness.found_by.as_str(),
                "rule": witness.weakened_rule.as_str(),
                "previous": format!("{:?}", witness.previous_outcome),
                "candidate": format!("{:?}", witness.candidate_outcome),
                "description": witness.probe_description,
            }),
        );
    }
    Ok(Value::Object(cases))
}

pub(super) fn run(options: Options) -> Result<()> {
    let roots = load_trust_roots(&options.trust_roots, &options.trust_roots_digest)?;
    let current = read_envelope(&options.current)?;
    let current_pin = sha256(&canonical_bytes_of(&current)?);
    ensure!(
        current_pin == Sha256Digest::from_hex(&options.current_digest)?,
        "unexpected predecessor"
    );
    let as_of = resolve_time(None)?;
    let (doc, _) = verify_policy_bundle_envelope(&current, &roots, as_of)?;
    ensure!(
        roots.custody() == KeyCustody::Evaluation
            && doc.trust_domain.as_str() == "drill.example"
            && doc.version == 1
            && !doc.is_rollback
            && matches!(&doc.kind, PolicyBundleKind::Platform { floor_cedar, floor_exceptions, teams }
             if floor_cedar == FLOOR && floor_exceptions.is_empty()
             && matches!(teams.as_slice(), [team] if team.namespace.as_str() == "finance")),
        "unexpected test deployment"
    );
    let corpus: Corpus = read_json(local_file::open_trusted_read(&options.corpus)?)?;
    let corpus_pin = sha256(&canonical_bytes_of(&corpus)?);
    ensure!(
        corpus_pin == Sha256Digest::from_hex(&options.corpus_digest)?,
        "unexpected replay corpus"
    );
    let request = FloorPublication {
        current: &current,
        floor_cedar: FLOOR,
        recorded_corpus: &corpus.replay()?,
        inventory: &TeamInventory::default(),
        roots: &roots,
        as_of,
    };
    let refused = controls(&request)?;
    let (signed, target) = match options.action {
        Action::Propose { signer_key, output } => {
            (request.propose(&signing_key(&signer_key)?)?, Some(output))
        }
        Action::Cosign {
            proposal,
            signer_key,
            output,
        } => (
            request.cosign(&read_envelope(&proposal)?, &signing_key(&signer_key)?)?,
            Some(output),
        ),
        Action::Review { successor } => (request.review(&read_envelope(&successor)?)?, None),
    };
    ensure!(
        signed.proof.team_confinement_proved
            && signed.proof.floor_monotonicity_proved
            && signed.proof.non_skippable_forbids_proved
            && signed.proof.verified_team_count == 1,
        "incomplete proof report"
    );
    let bytes = canonical_bytes_of(&signed.envelope)?;
    if let Some(path) = target {
        write_new(&path, &bytes)?;
    }
    let report = json!({
        "version": signed.document.version,
        "floor_sha256": sha256(FLOOR.as_bytes()),
        "current_sha256": current_pin, "envelope_sha256": sha256(&bytes),
        "corpus_sha256": corpus_pin, "refusals": refused,
        "signers": signed.signers.iter().map(|s| s.subject.as_str()).collect::<Vec<_>>(),
        "release_authorized": false,
    });
    #[expect(clippy::print_stdout, reason = "CLI prints a public review summary")]
    {
        println!("{report}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listing_decisions_require_both_original_input_digests() -> Result<()> {
        let observation = |write, label: &str| -> Result<Observation> {
            Ok(Observation {
                input_sha256: sha256(&listing(write)?.canonical_document().context("fixture")?),
                decision: label.to_owned(),
            })
        };
        let mut corpus = Corpus {
            get_record: observation(false, "allow")?,
            annotate_record: observation(true, "deny")?,
        };
        assert_eq!(corpus.replay()?, [listing(false)?, listing(true)?]);
        corpus.annotate_record.decision = "error".to_owned();
        assert!(corpus.replay().is_err());
        corpus.annotate_record.decision = "deny".to_owned();
        corpus.annotate_record.input_sha256 = corpus.get_record.input_sha256;
        assert!(corpus.replay().is_err());
        Ok(())
    }
}
