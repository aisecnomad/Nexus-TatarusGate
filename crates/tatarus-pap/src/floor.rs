//! The PAP signs exactly the floor evaluated by the policy engine.
//! Keep the compatibility import without duplicating the Cedar source.

pub use tatarus_policy::RELEASE_1A_FLOOR;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use tatarus_policy::{
        ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleSource, BundleVersion, PlatformFloor, PolicySchema,
    };

    fn base_schema() -> PolicySchema {
        PolicySchema::parse(BASE_SCHEMA).unwrap()
    }

    fn source<'a>(schema: &'a PolicySchema, text: &'a str) -> BundleSource<'a> {
        BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(1),
            schema,
            policies: text,
        }
    }

    #[test]
    fn release_1a_floor_loads_as_platform_floor() {
        let schema = base_schema();
        let floor = PlatformFloor::load(&source(&schema, RELEASE_1A_FLOOR))
            .expect("floor should load without errors");
        // Every rule id is prefixed with `platform::`.
        assert!(floor.rule_ids().all(|r| r.is_platform()));
    }

    #[test]
    fn release_1a_floor_has_expected_rule_count() {
        let schema = base_schema();
        let floor = PlatformFloor::load(&source(&schema, RELEASE_1A_FLOOR)).unwrap();
        assert_eq!(
            RELEASE_1A_FLOOR.as_bytes(),
            tatarus_policy::RELEASE_1A_FLOOR.as_bytes()
        );
        assert_eq!(floor.rule_ids().count(), 8);
    }

    #[test]
    fn release_1a_floor_contains_exfiltration_guard() {
        let schema = base_schema();
        let floor = PlatformFloor::load(&source(&schema, RELEASE_1A_FLOOR)).unwrap();
        let ids: Vec<String> = floor.rule_ids().map(|r| r.to_string()).collect();
        assert!(
            ids.iter()
                .any(|id| id == "platform::tainted-sink-needs-approval"),
            "missing exfiltration guard rule"
        );
    }

    #[test]
    fn release_1a_floor_contains_key_custody_guard() {
        let schema = base_schema();
        let floor = PlatformFloor::load(&source(&schema, RELEASE_1A_FLOOR)).unwrap();
        let ids: Vec<String> = floor.rule_ids().map(|r| r.to_string()).collect();
        assert!(
            ids.iter()
                .any(|id| id == "platform::high-impact-needs-hardware-keys"),
            "missing key custody guard rule"
        );
    }
}
