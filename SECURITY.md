# Security policy

TatarusGate is security software. A bug in it can let an agent do something policy should have stopped. Please report vulnerabilities privately.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: **Security → Report a vulnerability** on this repository. Do not open a public issue, pull request or discussion for a vulnerability.

Include:

- the component (crate and function, or gate), and the version or commit;
- the attack: preconditions, steps, and what the attacker gains;
- a minimal reproduction, ideally a failing test;
- whether you believe it is being exploited.

We acknowledge reports within 3 working days and aim to agree a fix and disclosure date within 14 days. We credit reporters who want credit.

## Scope

In scope:

- **Fail-open:** anything that makes a gate allow when it should deny, hold or answer 503.
- **Authorization:** bypasses of approval binding (`H`), taint rules, pins, or token verification and exchange.
- **Evidence:** forgery, undetected truncation or rewriting of receipts and checkpoints.
- **Parsing:** parser differentials between what is authorized and what is forwarded.
- **Leaks:** leaks of keys, call handles, approval codes or policy text to callers or logs.
- **Supply chain:** issues in this repository's build and CI.

Out of scope:

- Findings that need the attacker to control the Engine process or its signing keys.
- Issues in upstream dependencies; report those upstream, and tell us if they affect TatarusGate.
- Missing features listed as "Not started" in [`docs/traceability.md`](docs/traceability.md).

## Supported versions

The project is pre-alpha. Only the `main` branch receives fixes.

## Handling secrets

Never put a real key, token or credential in an issue, pull request, test vector or log. If one was committed, treat it as exposed: rotate it, then remove it.
