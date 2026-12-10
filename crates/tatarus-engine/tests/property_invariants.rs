//! Property-based security invariants for `tatarus-engine`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use proptest::prelude::*;
use tatarus_core::{Subject, Txn, UnixMillis};
use tatarus_engine::{BudgetKey, BudgetLedger, BudgetPolicy, OutageShare};

proptest! {
    /// For any global cap and cluster size N >= 1, the sum of per-node Valkey
    /// outage shares NEVER exceeds the global cap (`DEP-154`).
    #[test]
    fn outage_per_node_shares_never_exceed_global_cap(
        global_cap in 0_u64..10_000_000,
        nodes in 1_u64..256,
    ) {
        let share = OutageShare {
            valkey_down: true,
            cluster_nodes: nodes,
        }
        .effective_cap(global_cap);
        let total = share.saturating_mul(nodes);
        prop_assert!(total <= global_cap);
    }

    /// Releasing a rejected reservation always restores the exact pre-reservation
    /// usage regardless of how many times `release` is called (`LIFE-147`).
    #[test]
    fn release_restores_exact_usage_and_is_idempotent(
        cap in 1_u64..100_000,
        est in 0_u64..100_000,
        extra_releases in 1_usize..5,
    ) {
        let mut ledger = BudgetLedger::new(BudgetPolicy {
            unit_cap: cap,
            txn_call_cap: 200,
            window_secs: 60,
        });
        let key = BudgetKey {
            tenant_id: "t-prop".to_owned(),
            subject: Subject::parse("usr_0000000000000009").unwrap(),
            pod: None,
        };
        let txn = Txn::parse("del-00000000-0000-4000-8000-000000000088").unwrap();
        let now = UnixMillis(1_800_000_000_000);

        if est <= cap {
            let res = ledger
                .reserve(&key, &txn, est, OutageShare::CONNECTED, now)
                .unwrap();
            prop_assert_eq!(ledger.total_used(&key), est);
            prop_assert!(ledger.release(&key, res));
            for _ in 0..extra_releases {
                prop_assert!(!ledger.release(&key, res));
            }
            prop_assert_eq!(ledger.total_used(&key), 0);
            prop_assert_eq!(ledger.txn_call_count("t-prop", &txn), 0);
        } else {
            prop_assert!(
                ledger
                    .reserve(&key, &txn, est, OutageShare::CONNECTED, now)
                    .is_err()
            );
            prop_assert_eq!(ledger.total_used(&key), 0);
        }
    }
}
