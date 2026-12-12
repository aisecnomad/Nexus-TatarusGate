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

## Additional Linux command hook profiles

Install the same administrator-owned binary with the following literal arguments.
Append the absolute socket path and daemon UID as in the table above. Configure
all tools, both stages, synchronous execution and no agent-supplied command
arguments. The launcher selects the dialect. The daemon must authorize the
exact new agent identity and bind both events to the same authenticated
session, call ID, workspace, tool and input. Roll out daemon support first.
A new agent must stay disabled until a managed launch, denial, timeout,
daemon outage and receipt reconciliation have been exercised on that build.

| Host | Pre-tool arguments | Post-tool arguments | Native fields |
|---|---|---|---|
| [Cursor / Agents Window](https://docs.grok.com/build/agents-window/hooks) | `cursor preToolUse` | `cursor postToolUse` | Conversation ID, tool-use ID and string output. Redacted object results are refused. |
| [Grok Build Terminal UI](https://docs.grok.com/build/features/hooks) | `grok-build PreToolUse` | `grok-build PostToolUse` | Require the [native event envelope](https://github.com/xai-org/grok-build/blob/2bdd1d6a6369de0e8c68132ea4539e9abd9e14a8/crates/codegen/xai-grok-hooks/src/event.rs) with explicit false truncation flags. Conflicting aliases are refused. |
| [Google Antigravity](https://antigravity.google/docs/hooks/) | `antigravity PreToolUse` | `antigravity PostToolUse` | Conversation ID and nested tool call. The post hook reports only `Stage::Completed { failed }`. No output inspection is possible here. |

### Verify the installed command contract

These are the command contracts reviewed on 2026-12-12. Record the host build,
managed configuration, redacted native events and observed outcomes before
enabling it. A translator test alone cannot establish the host behavior.

| Profile and upstream contract | Successful pre-tool response | Pre-tool refusal and process failure | Can a rejected post hook withhold output? |
|---|---|---|---|
| [Cursor](https://cursor.com/docs/hooks) / [Agents Window](https://docs.grok.com/build/agents-window/hooks#pretooluse) | Exit 0 with the required `permission: allow`. Keep disabled unless a native prompt still fires. | `permission: deny` and exit 2. Require command-level `failClosed: true` for timeouts, malformed output and crashes. | No general guarantee. This adapter never requests MCP output replacement. |
| [Grok Build Terminal](https://docs.grok.com/build/features/hooks) | Exit 0 with [empty stdout](https://github.com/xai-org/grok-build/blob/2bdd1d6a6369de0e8c68132ea4539e9abd9e14a8/crates/codegen/xai-grok-hooks/src/runner/command.rs#L685-L805). | `decision: deny` and exit 2. Require `failClosed: true` on the pre-tool command. | No. Treat post-tool delivery as passive. |
| [Antigravity](https://antigravity.google/docs/hooks/) | Exit 0 with `decision: allow`, delegating to later hooks and default policy. Never request automatic approval. | Exit 0 with `decision: deny`. A failed process or invalid response has no dependable denial here. Require the managed devcontainer boundary sidecar. | No. Completion conveys no tool output. |

The translator flushes each JSON response before reporting success. Invalid
stdin, an unavailable authority and an approval request all follow the refusal
path. Successful post hooks emit `{}`. A rejected post hook exits 2. Pin the
model endpoint to the gateway and enforce OS isolation independently. If a
host can execute on hook failure, require the boundary sidecar or keep local
tools disabled. Do not infer inspection from post-hook status.

Upgrade the daemon first. Its authority must handle `Stage::Completed`
explicitly, record uninspected taint even for a successful completion and
refuse output release without independent inspection. The daemon rejects
legacy Antigravity results in `Stage::After`. During rollback disable tools
before downgrading either binary, then requalify the pair.

For each installed build, check an ordinary permit and a host-native prompt
with a harmless tool. The latter must still prompt after a daemon permit.
Check an explicit denial, approval request, stopped daemon, failed launch,
malformed verdict and timeout. Verify zero prohibited executions at the tool,
check containment independently, then reconcile receipts. Repeat after any
host update. A missing prompt, uncontained call or missing receipt blocks
enablement.
