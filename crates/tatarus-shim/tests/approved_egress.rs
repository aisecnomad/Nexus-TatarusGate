//! Exercise the serial dispatch boundary with an instrumented trusted port.
#![cfg(unix)]

#[cfg(test)]
mod tests {

    use std::cell::{Cell, RefCell};
    use std::fs::{self, DirBuilder, Permissions};
    use std::num::NonZeroU8;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use tatarus_core::{
        BackendName, Jti, ManualClock, Namespace, OperationId, PodUid, ResourceUri, ScopeName,
        Sha256Digest, SpiffeId, Subject, ToolName, Txn, UnixMillis, UserHandle,
    };
    use tatarus_sandbox_model::{
        EgressDestination, EgressRuleSet, HttpMethod, OperationTemplate, PropagationMode,
        TemplateSet,
    };
    use tatarus_shim::ShimConfig;
    use tatarus_shim::egress::{
        Approval, ApprovedEgress, Authority, Binding, Delivery, Peer, Policy, Refusal, Request,
        Reservation, ReservedOperationFinding, VerifiedHandle,
    };

    const HOST: &str = "api.example";
    const SIGNED: &[u8] = b"fixture";

    struct Home(PathBuf);

    impl Home {
        fn new() -> Self {
            static ID: AtomicU64 = AtomicU64::new(0);
            let id = ID.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("tg-shim-{}-{id}", std::process::id()));
            tatarus_shim::egress::provision(&path, &peer(), &policy().server).unwrap();
            Self(path)
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn peer() -> Peer {
        Peer {
            tenant: Namespace::parse("retail").unwrap(),
            workload: SpiffeId::parse("spiffe://company.test/ns/retail/sa/server").unwrap(),
            instance: PodUid::parse("pod-1").unwrap(),
        }
    }

    fn request() -> Request {
        Request {
            method: HttpMethod::Post,
            destination: ResourceUri::parse("https://api.example/v1/accounts/x").unwrap(),
            body: br#"{"amount":10}"#.to_vec(),
        }
    }

    fn rule(tool: &str, scope: &str) -> Reservation {
        Reservation {
            tool: ToolName::parse(tool).unwrap(),
            scope: ScopeName::parse(scope).unwrap(),
            templates: TemplateSet {
                templates: vec![OperationTemplate {
                    method: HttpMethod::Post,
                    host: HOST.into(),
                    path_prefix: "/v1/accounts/".into(),
                }],
            },
            max_uses: None,
        }
    }

    fn policy() -> Policy {
        Policy {
            peer: peer(),
            server: BackendName::parse("payments").unwrap(),
            registry: Sha256Digest::from_bytes([7; 32]),
            egress: EgressRuleSet {
                allow: vec![EgressDestination {
                    host: HOST.into(),
                    port: 443,
                    require_tls: true,
                }],
            },
            reservations: vec![rule("pay", "payments:pay")],
        }
    }

    struct Fixture {
        handle: VerifiedHandle,
        approval: Approval,
        checks: Cell<u8>,
        clock: ManualClock,
        revoke: bool,
        expire: bool,
        unknown: bool,
        findings: RefCell<Vec<ReservedOperationFinding>>,
        sent: RefCell<Vec<Request>>,
    }

    impl Fixture {
        fn new() -> Self {
            let p = policy();
            let binding = Binding {
                peer: p.peer,
                server: p.server,
                registry: p.registry,
                txn: Txn::from_random([1; 16]),
                subject: Subject::User(UserHandle::from_bytes([4; 8])),
                tool: ToolName::parse("pay").unwrap(),
                scope: ScopeName::parse("payments:pay").unwrap(),
                operation: OperationId::from_random([3; 16]),
                approval: Sha256Digest::from_bytes([5; 32]),
            };
            Self {
                handle: VerifiedHandle {
                    binding: binding.clone(),
                    id: Jti::from_random([2; 16]),
                    origin: ResourceUri::parse("https://api.example").unwrap(),
                    issued: UnixMillis(1000),
                    expires: UnixMillis(31_000),
                },
                approval: Approval {
                    binding,
                    request: request(),
                },
                checks: Cell::new(0),
                clock: ManualClock::new(UnixMillis(2000)),
                revoke: false,
                expire: false,
                unknown: false,
                findings: RefCell::new(Vec::new()),
                sent: RefCell::new(Vec::new()),
            }
        }

        fn open(&self, home: &Home, p: Policy) -> Result<ApprovedEgress<&Self>, Refusal> {
            let cfg =
                ShimConfig::new(peer().workload, PropagationMode::ProxyShim, 1, 30_000, 2).unwrap();
            ApprovedEgress::open(cfg, p, self, &home.0)
        }
    }

    impl Authority for &Fixture {
        fn verify_live(&mut self, bytes: &[u8]) -> Option<VerifiedHandle> {
            if bytes != SIGNED {
                return None;
            }
            self.checks.set(self.checks.get().saturating_add(1));
            if self.checks.get() == 2 {
                if self.revoke {
                    return None;
                }
                if self.expire {
                    self.clock.set(self.handle.expires);
                }
            }
            Some(self.handle.clone())
        }

        fn approval(&mut self, op: &OperationId) -> Option<Approval> {
            (op == &self.approval.binding.operation).then(|| self.approval.clone())
        }

        fn reserved_operation(&mut self, finding: ReservedOperationFinding) {
            self.findings.borrow_mut().push(finding);
        }

        fn send_once(&mut self, dispatch: tatarus_shim::egress::Dispatch<'_>) -> Delivery {
            let h = dispatch.handle();
            let approved = dispatch.request();
            assert!(h.binding == self.handle.binding);
            self.sent.borrow_mut().push(approved.clone());
            if self.unknown {
                Delivery::OutcomeUnknown
            } else {
                Delivery::Acknowledged
            }
        }
    }

    fn send(gate: &mut ApprovedEgress<&Fixture>, f: &Fixture, n: u8) -> Result<Delivery, Refusal> {
        gate.dispatch(
            &f.clock,
            &peer(),
            SIGNED,
            &request(),
            NonZeroU8::new(n).unwrap(),
        )
    }

    #[test]
    fn only_the_decided_bytes_and_origin_reach_the_credential_adapter() {
        let home = Home::new();
        let f = Fixture::new();
        let mut gate = f.open(&home, policy()).unwrap();
        for proposed in [
            Request {
                body: br#"{"amount":1000}"#.to_vec(),
                ..request()
            },
            Request {
                method: HttpMethod::Delete,
                ..request()
            },
            Request {
                destination: ResourceUri::parse("https://api.example/v1/accounts/y").unwrap(),
                ..request()
            },
            Request {
                destination: ResourceUri::parse("https://api.example:8443/v1/accounts/x").unwrap(),
                ..request()
            },
            Request {
                destination: ResourceUri::parse("https://other.example/v1/accounts/x").unwrap(),
                ..request()
            },
        ] {
            assert_eq!(
                gate.dispatch(&f.clock, &peer(), SIGNED, &proposed, NonZeroU8::MIN),
                Err(Refusal::Operation)
            );
        }
        for source in [
            Peer {
                tenant: Namespace::parse("other").unwrap(),
                ..peer()
            },
            Peer {
                instance: PodUid::parse("pod-2").unwrap(),
                ..peer()
            },
        ] {
            assert_eq!(
                gate.dispatch(&f.clock, &source, SIGNED, &request(), NonZeroU8::MIN),
                Err(Refusal::Operation)
            );
        }
        assert_eq!(
            gate.dispatch(&f.clock, &peer(), b"unverified", &request(), NonZeroU8::MIN),
            Err(Refusal::Authority)
        );
        assert!(f.sent.borrow().is_empty());
        assert_eq!(fs::read_dir(&home.0).unwrap().count(), 1);
        assert_eq!(send(&mut gate, &f, 1), Ok(Delivery::Acknowledged));
        assert!(f.sent.borrow().as_slice() == [request()]);
        assert_eq!(send(&mut gate, &f, 1), Err(Refusal::Spent));
        assert_eq!(send(&mut gate, &f, 2), Err(Refusal::Spent));
        assert_eq!(f.sent.borrow().len(), 1);
    }

    #[test]
    fn origin_pin_and_egress_rules_both_apply_even_for_an_approved_request() {
        let home = Home::new();
        let mut f = Fixture::new();
        f.handle.origin = ResourceUri::parse("https://other.example").unwrap();
        assert_eq!(
            send(&mut f.open(&home, policy()).unwrap(), &f, 1),
            Err(Refusal::Operation)
        );
        f.handle.origin = ResourceUri::parse("https://api.example").unwrap();
        let mut p = policy();
        p.egress.allow.clear();
        assert_eq!(
            send(&mut f.open(&home, p).unwrap(), &f, 1),
            Err(Refusal::Operation)
        );
        assert!(f.sent.borrow().is_empty());
    }

    #[test]
    fn wrong_scope_is_refused_without_reporting_another_tools_use() {
        let home = Home::new();
        let mut f = Fixture::new();
        f.handle.binding.scope = ScopeName::parse("payments:status").unwrap();
        f.approval.binding = f.handle.binding.clone();
        let mut p = policy();
        p.reservations.insert(0, rule("status", "payments:status"));
        let mut gate = f.open(&home, p).unwrap();
        assert_eq!(send(&mut gate, &f, 1), Err(Refusal::Operation));
        assert!(f.findings.borrow().is_empty());
        assert!(f.sent.borrow().is_empty());
        assert_eq!(fs::read_dir(&home.0).unwrap().count(), 1);
    }

    #[test]
    fn a_root_prefix_does_not_authorize_a_pathless_origin() {
        let home = Home::new();
        let mut f = Fixture::new();
        let mut p = policy();
        p.reservations[0].templates.templates[0].path_prefix = "/".into();
        f.approval.request.destination = f.handle.origin.clone();
        let mut gate = f.open(&home, p).unwrap();
        assert_eq!(
            gate.dispatch(
                &f.clock,
                &peer(),
                SIGNED,
                &f.approval.request,
                NonZeroU8::MIN
            ),
            Err(Refusal::Operation)
        );
        assert!(f.sent.borrow().is_empty());
        assert_eq!(fs::read_dir(&home.0).unwrap().count(), 1);
    }

    #[test]
    fn a_reserved_operation_requires_a_template_for_the_requesting_tool_and_scope() {
        let home = Home::new();
        let mut f = Fixture::new();
        f.handle.binding.tool = ToolName::parse("status").unwrap();
        f.handle.binding.scope = ScopeName::parse("payments:status").unwrap();
        f.approval.binding = f.handle.binding.clone();
        let mut p = policy();
        let mut unrelated = rule("history", "payments:history");
        unrelated.templates.templates[0].method = HttpMethod::Get;
        p.reservations.insert(0, unrelated);
        p.reservations[1]
            .templates
            .templates
            .push(OperationTemplate {
                method: HttpMethod::Post,
                host: HOST.into(),
                path_prefix: "/v1/transfers".into(),
            });
        let mut gate = f.open(&home, p).unwrap();
        assert_eq!(send(&mut gate, &f, 1), Err(Refusal::Operation));
        let transfer = Request {
            destination: ResourceUri::parse("https://api.example/v1/transfers/23").unwrap(),
            ..request()
        };
        let second = NonZeroU8::new(2).unwrap();
        assert_eq!(
            gate.dispatch(&f.clock, &peer(), SIGNED, &transfer, second),
            Err(Refusal::Operation)
        );
        assert!(f.sent.borrow().is_empty());
        let finding = |template_index, usage| ReservedOperationFinding {
            server: f.handle.binding.server.clone(),
            registry: f.handle.binding.registry,
            reservation_index: 1,
            template_index,
            handle_id: f.handle.id.clone(),
            operation: f.handle.binding.operation.clone(),
            usage,
        };
        assert!(f.findings.borrow().as_slice() == [finding(0, NonZeroU8::MIN), finding(1, second)]);
        assert_eq!(fs::read_dir(&home.0).unwrap().count(), 1);
        drop(gate);
        let mut p = policy();
        p.reservations.push(rule("status", "payments:status"));
        let mut gate = f.open(&home, p).unwrap();
        assert_eq!(send(&mut gate, &f, 1), Ok(Delivery::Acknowledged));
    }

    #[test]
    fn wrong_approval_subject_or_digest_never_spends_the_call() {
        let home = Home::new();
        let mut f = Fixture::new();
        f.approval.binding.subject = Subject::User(UserHandle::from_bytes([9; 8]));
        assert_eq!(
            send(&mut f.open(&home, policy()).unwrap(), &f, 1),
            Err(Refusal::Operation)
        );
        f.approval.binding = f.handle.binding.clone();
        f.approval.binding.approval = Sha256Digest::from_bytes([8; 32]);
        assert_eq!(
            send(&mut f.open(&home, policy()).unwrap(), &f, 1),
            Err(Refusal::Operation)
        );
        assert!(f.sent.borrow().is_empty());
        assert_eq!(fs::read_dir(&home.0).unwrap().count(), 1);
    }

    #[test]
    fn a_second_worker_and_an_insecure_or_replaced_home_are_refused() {
        let home = Home::new();
        let f = Fixture::new();
        let mut gate = f.open(&home, policy()).unwrap();
        assert!(matches!(f.open(&home, policy()), Err(Refusal::Storage)));
        fs::set_permissions(&home.0, Permissions::from_mode(0o750)).unwrap();
        assert_eq!(send(&mut gate, &f, 1), Err(Refusal::Storage));
        fs::remove_dir_all(&home.0).unwrap();
        DirBuilder::new().mode(0o700).create(&home.0).unwrap();
        assert_eq!(send(&mut gate, &f, 1), Err(Refusal::Storage));
        assert!(f.sent.borrow().is_empty());
        drop(gate);
        assert!(matches!(f.open(&home, policy()), Err(Refusal::Storage)));
        assert_eq!(
            tatarus_shim::egress::provision(&home.0, &peer(), &policy().server),
            Err(Refusal::Storage)
        );
    }

    #[test]
    fn changed_authority_or_expiry_after_sync_burns_the_use_without_dispatch() {
        for revoke in [true, false] {
            let home = Home::new();
            let mut f = Fixture::new();
            f.revoke = revoke;
            f.expire = !revoke;
            let mut gate = f.open(&home, policy()).unwrap();
            assert_eq!(send(&mut gate, &f, 1), Err(Refusal::Authority));
            assert!(f.sent.borrow().is_empty());
            drop(gate);
            let fresh = Fixture::new();
            assert_eq!(
                send(&mut fresh.open(&home, policy()).unwrap(), &fresh, 1),
                Err(Refusal::Spent)
            );
            assert!(fresh.sent.borrow().is_empty());
        }
    }

    #[test]
    fn ambiguous_effect_and_restart_never_refund_the_operation_or_handle() {
        let home = Home::new();
        let mut f = Fixture::new();
        f.unknown = true;
        assert_eq!(
            send(&mut f.open(&home, policy()).unwrap(), &f, 1),
            Ok(Delivery::OutcomeUnknown)
        );
        assert_eq!(f.sent.borrow().len(), 1);
        let mut fresh = Fixture::new();
        fresh.handle.id = Jti::from_random([99; 16]);
        assert_eq!(
            send(&mut fresh.open(&home, policy()).unwrap(), &fresh, 1),
            Err(Refusal::Spent)
        );
        fresh.handle.id = f.handle.id.clone();
        fresh.handle.binding.operation = OperationId::from_random([88; 16]);
        fresh.approval.binding = fresh.handle.binding.clone();
        assert_eq!(
            send(&mut fresh.open(&home, policy()).unwrap(), &fresh, 1),
            Err(Refusal::Spent)
        );
        assert!(fresh.sent.borrow().is_empty());
    }

    #[test]
    fn interrupted_reservation_does_not_restart_an_operation() {
        let home = Home::new();
        let f = Fixture::new();
        // A crash after the operation marker but before the token marker.
        let first = home.0.join(format!("{}.1", f.handle.binding.operation));
        fs::File::create_new(first).unwrap().sync_all().unwrap();
        let mut gate = f.open(&home, policy()).unwrap();
        assert_eq!(send(&mut gate, &f, 1), Err(Refusal::Spent));
        assert!(f.sent.borrow().is_empty());
    }

    #[test]
    fn three_explicit_uses_survive_reopen_and_never_admit_a_fourth() {
        let home = Home::new();
        let f = Fixture::new();
        for (n, allowed) in [(1, true), (2, true), (2, false), (3, true), (4, false)] {
            let mut p = policy();
            p.reservations[0].max_uses = NonZeroU8::new(3);
            let mut gate = f.open(&home, p).unwrap();
            let result = send(&mut gate, &f, n);
            if !allowed {
                assert_eq!(result, Err(Refusal::Spent));
            } else {
                assert_eq!(result, Ok(Delivery::Acknowledged));
            }
        }
        assert_eq!(f.sent.borrow().len(), 3);
    }

    #[test]
    fn handle_debug_omits_the_credential_reference() {
        let token = Sha256Digest::from_bytes([29; 32]);
        let handle = tatarus_shim::CallHandle::new(peer().workload, token, UnixMillis(42), 30_000);
        assert!(!format!("{handle:?}").contains(&token.to_hex()));
    }
}
