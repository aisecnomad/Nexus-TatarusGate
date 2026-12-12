# Managed pre-tool and post-tool checks

Build `cargo build --locked -p tatarus-middleware --bin tatarus-hook` on
Linux. Install the binary outside the workspace with administrator-only write
access. Start the managed daemon on a private Unix socket. Its account must
differ from the account running the coding agent. On both hosts use synchronous
command hooks with no tool filter, no shell substitution of event fields and
an outer timeout of at least five seconds. Example commands for a root-owned
socket follow. Substitute the actual daemon UID at installation.

| Host | Managed event | Command |
|---|---|---|
| Claude Code | PreToolUse | `/opt/tatarus/bin/tatarus-hook claude-code PreToolUse /run/tatarus/hook.sock 0` |
| Claude Code | PostToolUse | `/opt/tatarus/bin/tatarus-hook claude-code PostToolUse /run/tatarus/hook.sock 0` |
| Codex CLI | PreToolUse | `/opt/tatarus/bin/tatarus-hook codex-cli PreToolUse /run/tatarus/hook.sock 0` |
| Codex CLI | PostToolUse | `/opt/tatarus/bin/tatarus-hook codex-cli PostToolUse /run/tatarus/hook.sock 0` |

The agent supplies JSON on stdin. Only the event name, session and call IDs,
workspace, tool, input and post-tool result enter the translator. Require
the daemon's `Authority::hook` implementation to resolve the registered
session from the kernel account, validate workspace ownership and privileges,
correlate the invocation, check current policy and revocation, persist taint
and write a cooperative receipt before allowing. Treat every client field as
untrusted. The default authority denies. Both agents share a strict subset
of the [Claude Code](https://code.claude.com/docs/en/hooks) and
[Codex CLI](https://developers.openai.com/codex/hooks/) contracts.

Exit 0 with empty stdout leaves the host's own checks in place. All other
decisions, including a required signed approval, produce exit 2 with static
feedback. This profile denies interactive approvals and input rewrites.
A post-tool block cannot undo the effect. Failure to launch a hook, host
timeouts and uninstrumented tools require independent containment. Lock the
model endpoint and egress to the gateway, require the OS sandbox or boundary
sidecar and protect the executable, socket directory and managed settings.
Do not enable disconnected use until the daemon has a signed, unexpired
offline profile. A missing daemon always blocks.

For a managed laptop, verify the canonical `offline::Profile` envelope under
two independent administrator public keys using `VerifiedProfile::verify`.
Keep the highest accepted version, device ID, active bundle digest, last
complete sync and a nondecreasing clock watermark outside agent control.
Only a complete gateway and revocation refresh advances the sync time.
On Linux, serve the middleware socket with
`tatarus_hook_daemon::managed::OfflineDaemon` for the disconnected profile.
Use a dedicated hook socket. This authority refuses generic framework
registrations. It reads the PID, UID and GID from the same connection.
Implement `Workstation::lookup` against trusted live registration state.
Pin the host, workspace, session, expected skill and delegation tree outside
the event. Revoke the registration on host exit or skill replacement.

For each pre-tool and post-tool event the daemon compares its bundle and
last complete synchronization with sealed state and invokes
`VerifiedProfile::decide_for_tree`. In `ManagedEngine::advance_clock`,
compare the current device, version, bundle and synchronized time with
durable state and atomically advance the watermark before deciding. Reject
a stale state, rollback or failed write. At receipt commit recheck that
registration and atomically correlate the call ID, stage and exact input.
Persist a denial when correlation fails. Reject a replay without executing
the operation twice. Do not derive isolation or network
facts from shell syntax. A trusted local Engine must verify the session and
the actual sandbox, inspect the content and commit both taint and an
`offline_tainted` receipt to protected storage before returning success.
Only confined local edits and sandboxed tests with pinned operations are
eligible, from 15 minutes without a refresh up to 72 hours after entry or the
signed expiry, whichever comes first. Network, credentials, protected files
and remote MCP remain disabled. A restart cannot reset the offline interval.
If device state, sealing or the local receipt sink is unavailable, deny.

Before enabling a host build, run a harmless allowed operation, then revoke
it, stop the daemon and repeat. Observe zero executions on both pre-tool
denials. Confirm post-tool policy and reconcile the resulting receipts.
Roll back to the previous managed binary and daemon together. If either is
unavailable, keep local tool access disabled.
