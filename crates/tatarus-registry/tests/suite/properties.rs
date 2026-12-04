//! Properties that hold over a whole range of values, where the other modules check chosen
//! ones: the dangerous reading of what a file leaves out, the two limits on an agent, the
//! canonical form of a file, and what a single changed byte of a signed file can do.

use proptest::prelude::*;
use tatarus_canon::{Limits, canonical_bytes_of, parse_as, to_value};
use tatarus_core::limits::delegation::{HOPS_CEILING, TAINT_WINDOW};
use tatarus_core::{ActionClass, DataZone, Effect, TaintFlags};
use tatarus_crypto::sha256;
use tatarus_registry::{RegistryFile, SourceLabels, ToolEntry, validate};

use crate::common::{World, agent_mut, backend_mut, bare_tool, valid_file};

const CLASSES: [ActionClass; 6] = [
    ActionClass::CodeExecution,
    ActionClass::FinancialTransaction,
    ActionClass::ProductionFilesystem,
    ActionClass::ProductionDatabase,
    ActionClass::ExternalSink,
    ActionClass::InternalRecord,
];

fn any_class() -> impl Strategy<Value = ActionClass> {
    prop::sample::select(CLASSES.to_vec())
}

fn any_effect() -> impl Strategy<Value = Effect> {
    prop::sample::select(vec![
        Effect::ReadOnly,
        Effect::Additive,
        Effect::Destructive,
    ])
}

fn any_zone() -> impl Strategy<Value = DataZone> {
    prop::sample::select(vec![DataZone::Zone1, DataZone::Zone2, DataZone::Zone3])
}

/// What a file may record about a tool's risk, each part present or left out.
#[derive(Debug, Clone)]
struct Recorded {
    effect: Option<Effect>,
    classes: Option<Vec<ActionClass>>,
    zone: Option<DataZone>,
    idempotent: Option<bool>,
    labels: Option<(bool, bool)>,
}

fn any_recorded() -> impl Strategy<Value = Recorded> {
    (
        prop::option::of(any_effect()),
        prop::option::of(prop::collection::vec(any_class(), 0..4)),
        prop::option::of(any_zone()),
        prop::option::of(any::<bool>()),
        prop::option::of((any::<bool>(), any::<bool>())),
    )
        .prop_map(|(effect, classes, zone, idempotent, labels)| Recorded {
            effect,
            classes,
            zone,
            idempotent,
            labels,
        })
}

fn tool_recording(recorded: &Recorded) -> ToolEntry {
    let mut tool = bare_tool("probe", "probe:use");
    if let Some(effect) = recorded.effect {
        tool = tool.with_effect(effect);
    }
    if let Some(classes) = &recorded.classes {
        tool = tool.with_action_classes(classes.clone());
    }
    if let Some(zone) = recorded.zone {
        tool = tool.with_output_zone(zone);
    }
    if let Some(idempotent) = recorded.idempotent {
        tool = tool.with_idempotent(idempotent);
    }
    if let Some((untrusted, sensitive)) = recorded.labels {
        tool = tool.with_source_labels(SourceLabels::new(untrusted, sensitive));
    }
    tool
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    /// A tool reads as what the file recorded, and as the most dangerous reading wherever
    /// the file recorded nothing, after the trip through the signed form.
    #[test]
    fn a_tool_reads_as_recorded_and_as_the_most_dangerous_where_nothing_is_recorded(
        recorded in any_recorded(),
    ) {
        let written = tool_recording(&recorded);
        let tool: ToolEntry =
            parse_as(&canonical_bytes_of(&written).unwrap(), &Limits::DEFAULT).unwrap();

        prop_assert_eq!(tool.effect(), recorded.effect.unwrap_or(Effect::Destructive));
        prop_assert_eq!(tool.idempotent(), recorded.idempotent.unwrap_or(false));
        prop_assert_eq!(tool.output_zone(), recorded.zone.unwrap_or(DataZone::Zone3));
        prop_assert_eq!(
            tool.source_labels(),
            recorded.labels.map_or(TaintFlags::ALL, |(untrusted_content, sensitive_data)| {
                TaintFlags { untrusted_content, sensitive_data }
            })
        );
        // A list that is missing or empty is every high-impact class, and no other.
        match recorded.classes.as_ref().filter(|classes| !classes.is_empty()) {
            Some(classes) => {
                for class in CLASSES {
                    prop_assert_eq!(
                        tool.action_classes().contains(class),
                        classes.contains(&class),
                        "{:?}",
                        class
                    );
                }
            }
            None => {
                for class in CLASSES {
                    prop_assert_eq!(
                        tool.action_classes().contains(class),
                        class != ActionClass::InternalRecord,
                        "{:?}",
                        class
                    );
                }
            }
        }
    }

    /// A member that is left out is not written, so that there is one spelling of "not
    /// recorded", and a file with any combination of them is its own canonical form.
    #[test]
    fn a_file_is_its_own_canonical_form_whatever_it_leaves_out(recorded in any_recorded()) {
        let mut file = valid_file();
        backend_mut(&mut file, "ledger").tools.push(tool_recording(&recorded));

        let value = to_value(&tool_recording(&recorded)).unwrap();
        for (member, present) in [
            ("effect", recorded.effect.is_some()),
            ("action_classes", recorded.classes.is_some()),
            ("output_zone", recorded.zone.is_some()),
            ("idempotent", recorded.idempotent.is_some()),
            ("source_labels", recorded.labels.is_some()),
        ] {
            prop_assert_eq!(value.get(member).is_some(), present, "{}", member);
        }

        let bytes = file.to_canonical_bytes().unwrap();
        let read: RegistryFile = parse_as(&bytes, &Limits::DEFAULT).unwrap();
        prop_assert_eq!(&read, &file);
        prop_assert_eq!(read.to_canonical_bytes().unwrap(), bytes);
    }

    /// Every hop budget up to the ceiling is accepted and every one above it is refused,
    /// and no accessor reads above the ceiling whatever the file says.
    #[test]
    fn a_hop_budget_is_accepted_exactly_up_to_the_ceiling(budget in any::<u8>()) {
        let mut file = valid_file();
        let agent = agent_mut(&mut file, "reconciler");
        *agent = agent.clone().with_hop_budget(budget);
        prop_assert_eq!(validate(&file).is_ok(), budget <= HOPS_CEILING);
        prop_assert!(agent_mut(&mut file, "reconciler").hop_budget() <= HOPS_CEILING);
    }

    /// Every taint window from the baseline up is accepted and every shorter one is
    /// refused, and no accessor reads below the baseline whatever the file says.
    #[test]
    fn a_taint_window_is_accepted_exactly_from_the_baseline_up(
        secs in prop_oneof![0u64..2_000, any::<u64>()],
    ) {
        let mut file = valid_file();
        let agent = agent_mut(&mut file, "reconciler");
        *agent = agent.clone().with_taint_window_secs(secs);
        prop_assert_eq!(validate(&file).is_ok(), secs >= TAINT_WINDOW.as_secs());
        prop_assert!(agent_mut(&mut file, "reconciler").taint_window() >= TAINT_WINDOW);
    }
}

proptest! {
    // Each case builds its own world (keys, roots, a version guard), so fewer of them.
    #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

    /// Change one byte of a signed file anywhere, to anything. Either it does not load, or
    /// it is the same Registry that was signed: no change of one byte makes a different
    /// Registry that two reviewers did not sign.
    #[test]
    fn one_changed_byte_of_a_signed_file_never_loads_as_a_different_registry(
        position in any::<prop::sample::Index>(),
        flip in 1u8..=255,
    ) {
        let world = World::new();
        let file = valid_file();
        let mut bytes = world.sign_by_two(&file);
        let at = position.index(bytes.len());
        bytes[at] ^= flip;

        if let Ok(registry) = world.load(&bytes) {
            prop_assert_eq!(registry.digest(), &sha256(&file.to_canonical_bytes().unwrap()));
        }
    }
}
