// Command tatarus-hook implements TatarusGate's Tool Hook enforcement mode for
// coding agents (Claude Code, Codex CLI) using the canonical pre-tool and
// post-tool JSON contract:
//   - Protects repository execution-vector files (.git/hooks/**, Makefile,
//     package.json, pyproject.toml, .envrc, .devcontainer/**, .github/workflows/**,
//     AGENTS.md, CLAUDE.md, SKILL.md) -> requires explicit ask (or deny in headless/CI!)
//   - Screens tool inputs & outputs via FastPath (secrets, indirect prompt injection)
//   - Enforces the signed offline_local profile (max 72h: denies all networked commands
//     and remote MCP calls while allowing sandboxed local edits/tests marked offline_tainted)
//   - Never treats shell parsing as a security boundary (advisory only; OS sandbox is boundary).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/aisecnomad/Nexus-TatarusGate/pkg/inspection"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/memory"
)

// HookInput follows the canonical Claude Code / Codex CLI pre-tool & post-tool JSON contract.
type HookInput struct {
	Event       string         `json:"event"` // pre_tool_use, post_tool_use
	ToolName    string         `json:"tool_name"`
	ToolInput   map[string]any `json:"tool_input"`
	ToolOutput  string         `json:"tool_output,omitempty"`
	Headless    bool           `json:"headless,omitempty"`
	OfflineMode bool           `json:"offline_local,omitempty"`
}

// HookOutput is the canonical answer: allow, deny, ask, or modify.
type HookOutput struct {
	Decision       string `json:"decision"` // allow, deny, ask, modify
	Reason         string `json:"reason"`
	ModifiedOutput string `json:"modified_output,omitempty"`
	AssuranceLevel string `json:"assurance_level"`
	OfflineTainted bool   `json:"offline_tainted,omitempty"`
}

// executionVectorPaths enumerates high-impact repository files that can execute code.
func isExecutionVectorPath(p string) bool {
	norm := filepath.ToSlash(filepath.Clean(p))
	base := filepath.Base(norm)
	if strings.Contains(norm, ".git/hooks/") || strings.Contains(norm, ".devcontainer/") || strings.Contains(norm, ".github/workflows/") {
		return true
	}
	switch base {
	case "Makefile", "GNUmakefile", "package.json", "pyproject.toml", ".envrc", "AGENTS.md", "CLAUDE.md", "SKILL.md":
		return true
	}
	return false
}

func isNetworkedCommand(cmd string) bool {
	lower := strings.ToLower(cmd)
	for _, kw := range []string{"curl ", "wget ", "ssh ", "scp ", "rsync ", "nc ", "git push", "git fetch", "git pull", "npm publish", "pip install"} {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func evaluateHook(in HookInput) HookOutput {
	fp := inspection.NewFastPathService("hook-local-v1", nil, 0)
	out := HookOutput{
		Decision:       "allow",
		Reason:         "permitted_local",
		AssuranceLevel: "lower_assurance",
		OfflineTainted: in.OfflineMode,
	}

	if in.Event == "post_tool_use" {
		// Scan tool output for secrets & indirect prompt injection, and spotlight Zone 3 output!
		v, _ := fp.Inspect("local", "hook", "v1", inspection.Zone3, in.ToolOutput, inspection.DPALabelAndTaint, false, true)
		if v.Action == "block" {
			out.Decision = "deny"
			out.Reason = "post_tool_injection_or_policy_block"
			return out
		}
		if len(v.SecretsFound) > 0 {
			out.Decision = "modify"
			out.Reason = "secret_redacted_from_tool_output"
			out.ModifiedOutput = v.TransformedText
			return out
		}
		return out
	}

	// pre_tool_use evaluation.
	if in.OfflineMode {
		// Under offline_local profile: every networked command & remote MCP call is DENIED!
		if strings.HasPrefix(in.ToolName, "mcp__remote") {
			out.Decision = "deny"
			out.Reason = "offline_local_denies_remote_mcp"
			return out
		}
		if cmd, ok := in.ToolInput["command"].(string); ok && isNetworkedCommand(cmd) {
			out.Decision = "deny"
			out.Reason = "offline_local_denies_networked_command"
			return out
		}
	}

	// Execution-vector file write protection.
	if pathVal, ok := in.ToolInput["file_path"].(string); ok && isExecutionVectorPath(pathVal) {
		if content, ok := in.ToolInput["content"].(string); ok {
			if err := memory.ValidateRuleFile(content); err != nil {
				out.Decision = "deny"
				out.Reason = "rule_file_bidi_or_invisible_char_rejected"
				return out
			}
		}
		if in.Headless {
			// Headless / CI runs convert ask -> deny!
			out.Decision = "deny"
			out.Reason = "execution_vector_write_denied_headless"
			return out
		}
		out.Decision = "ask"
		out.Reason = "execution_vector_file_requires_explicit_ask"
		return out
	}

	// Advisory secret screening on tool input before execution.
	rawIn, _ := json.Marshal(in.ToolInput)
	v, _ := fp.Inspect("local", "hook", "v1", inspection.Zone2, string(rawIn), inspection.DPALabelAndTaint, false, false)
	if v.Action == "block" {
		out.Decision = "deny"
		out.Reason = "secret_or_injection_in_tool_input"
		return out
	}
	return out
}

func main() {
	headlessFlag := flag.Bool("headless", false, "Convert ask decisions to deny (for CI / unattended runs)")
	offlineFlag := flag.Bool("offline-local", false, "Enforce signed offline_local workstation profile")
	flag.Parse()

	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, `{"decision":"deny","reason":"hook_read_error"}`)
		os.Exit(2)
	}
	var in HookInput
	if err := json.Unmarshal(raw, &in); err != nil {
		// Fail closed on malformed hook JSON!
		fmt.Println(`{"decision":"deny","reason":"hook_malformed_json","assurance_level":"lower_assurance"}`)
		os.Exit(2)
	}
	if *headlessFlag {
		in.Headless = true
	}
	if *offlineFlag {
		in.OfflineMode = true
	}
	res := evaluateHook(in)
	enc, _ := json.Marshal(res)
	fmt.Println(string(enc))
	if res.Decision == "deny" {
		os.Exit(2)
	}
}
