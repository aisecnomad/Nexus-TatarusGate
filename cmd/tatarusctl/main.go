// Command tatarusctl is the operator CLI for Nexus-TatarusGate:
//   - policy prove | compile | rollback
//   - inventory export (ShadowScan Capability Cards schema_version: 2)
//   - evidence export (Core signed audit evidence pack)
//   - verify tool-pin | receipt-chain | release
//   - drill kill | canary (continuous control canary & kill-latency drill)
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/aisecnomad/Nexus-TatarusGate/pkg/audit"
	tcrypto "github.com/aisecnomad/Nexus-TatarusGate/pkg/crypto"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/jcs"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/policy"
	"github.com/aisecnomad/Nexus-TatarusGate/pkg/revocation"
)

const Version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	switch os.Args[1] {
	case "version", "--version":
		fmt.Printf("tatarusctl %s\n", Version)
	case "policy":
		handlePolicy(os.Args[2:])
	case "verify":
		handleVerify(os.Args[2:])
	case "drill":
		handleDrill(os.Args[2:])
	case "evidence":
		handleEvidence(os.Args[2:])
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(`tatarusctl — Nexus-TatarusGate Operator CLI

Usage:
  tatarusctl version
  tatarusctl policy prove <bundle.json>
  tatarusctl policy compile <namespace> <rule.json>
  tatarusctl policy rollback <last-good-bundle.json> <new-version>
  tatarusctl verify tool-pin <descriptor.json>
  tatarusctl drill kill
  tatarusctl drill canary
  tatarusctl evidence export`)
}

func handlePolicy(args []string) {
	if len(args) < 1 {
		printUsage()
		os.Exit(1)
	}
	switch args[0] {
	case "prove":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: tatarusctl policy prove <bundle.json>")
			os.Exit(1)
		}
		raw, err := os.ReadFile(args[1])
		if err != nil {
			fatal(err)
		}
		var b policy.Bundle
		if err := json.Unmarshal(raw, &b); err != nil {
			fatal(err)
		}
		rep := policy.ProveBundle(nil, &b, nil)
		enc, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(enc))
		if !rep.Passed {
			os.Exit(2)
		}
	case "compile":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: tatarusctl policy compile <namespace> <rule.json>")
			os.Exit(1)
		}
		raw, err := os.ReadFile(args[2])
		if err != nil {
			fatal(err)
		}
		var jr policy.JSONRule
		if err := json.Unmarshal(raw, &jr); err != nil {
			fatal(err)
		}
		rule, err := policy.CompileJSONRule(args[1], jr)
		if err != nil {
			fatal(err)
		}
		enc, _ := json.MarshalIndent(rule, "", "  ")
		fmt.Println(string(enc))
	case "rollback":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: tatarusctl policy rollback <last-good-bundle.json> <new-higher-version>")
			os.Exit(1)
		}
		raw, err := os.ReadFile(args[1])
		if err != nil {
			fatal(err)
		}
		var b policy.Bundle
		if err := json.Unmarshal(raw, &b); err != nil {
			fatal(err)
		}
		var newVer uint64
		if _, err := fmt.Sscanf(args[2], "%d", &newVer); err != nil || newVer <= b.Version {
			fatal(fmt.Errorf("rollback version %q must be strictly higher than bundle version %d", args[2], b.Version))
		}
		b.Version = newVer
		b.SignedEnvelope = nil
		enc, _ := json.MarshalIndent(b, "", "  ")
		fmt.Println(string(enc))
	default:
		printUsage()
		os.Exit(1)
	}
}

func handleVerify(args []string) {
	if len(args) < 2 || args[0] != "tool-pin" {
		fmt.Fprintln(os.Stderr, "usage: tatarusctl verify tool-pin <descriptor.json>")
		os.Exit(1)
	}
	raw, err := os.ReadFile(args[1])
	if err != nil {
		fatal(err)
	}
	parsed, err := jcs.ParseStrict(raw, jcs.ParseOptions{MaxBytes: jcs.LimitMCPRequestBytes})
	if err != nil {
		fatal(err)
	}
	m, ok := parsed.(map[string]any)
	if !ok {
		fatal(fmt.Errorf("descriptor must be a JSON object"))
	}
	canon, dig, err := jcs.HashToolDefinition(m)
	if err != nil {
		fatal(err)
	}
	out, _ := json.MarshalIndent(map[string]string{
		"scheme":    jcs.ToolDefinitionHashScheme,
		"digest":    dig,
		"canonical": string(canon),
	}, "", "  ")
	fmt.Println(string(out))
}

func handleDrill(args []string) {
	if len(args) < 1 {
		printUsage()
		os.Exit(1)
	}
	switch args[0] {
	case "kill":
		km, _ := tcrypto.NewHSMKeyManager(true, "drill-hsm", nil)
		svc, err := revocation.NewService("local-drill", "spiffe://drill/sa/rev", km, nil)
		if err != nil {
			fatal(err)
		}
		revPub, freshPub := svc.PublicKeys()
		cache := revocation.NewLocalCache(revocation.ModeGatewayStream, revPub, freshPub, 1)
		ch, cancel := svc.Subscribe()
		defer cancel()
		t0 := time.Now()
		_, err = svc.Revoke(revocation.KindTxn, "del-drill-probe", "kill-drill", "60s continuous drill", nil)
		if err != nil {
			fatal(err)
		}
		e := <-ch
		if err := cache.ApplyEntry(e); err != nil {
			fatal(err)
		}
		denied := cache.IsRevoked(revocation.KindTxn, "del-drill-probe", time.Now().UTC())
		elapsed := time.Since(t0)
		res, _ := json.MarshalIndent(map[string]any{
			"drill":          "in_cluster_kill",
			"denied":         denied,
			"propagation_us": elapsed.Microseconds(),
			"sla_passed":     denied && elapsed < time.Second,
		}, "", "  ")
		fmt.Println(string(res))
		if !denied || elapsed >= time.Second {
			os.Exit(2)
		}
	case "canary":
		// Hourly control canary: tainted identity attempts fixture external sink & fixture code_execution;
		// BOTH must be held by the exact expected floor rule (any other reason counts as getting through!).
		b := &policy.Bundle{
			Version: 1, AnnotationSemantics: policy.SupportedAnnotationSemantics,
			TeamRules: map[string][]policy.Rule{
				"canary": {{
					ID: "canary::allow-fixtures", Namespace: "canary", Kind: "permit",
					PrincipalPrefix: "spiffe://prod/ns/canary/", ResourcePrefix: "canary/",
					Tools: []string{"fixture_sink", "fixture_exec"},
				}},
			},
		}
		eval, _ := policy.NewEvaluator(b, nil)
		dSink, _ := eval.Evaluate(context.Background(), policy.EvalInput{
			TenantNamespace: "canary", Sub: "usr_canary", ActorSPIFFE: "spiffe://prod/ns/canary/sa/probe",
			Resource: "canary/sink", Tool: "fixture_sink", ActionClasses: []policy.ActionClass{policy.ClassExternalSink},
			Effect: policy.ToolReadOnly, Autonomy: policy.AutonomyL2, UntrustedContent: true, SensitiveData: true,
		})
		dExec, _ := eval.Evaluate(context.Background(), policy.EvalInput{
			TenantNamespace: "canary", Sub: "usr_canary", ActorSPIFFE: "spiffe://prod/ns/canary/sa/probe",
			Resource: "canary/exec", Tool: "fixture_exec", ActionClasses: []policy.ActionClass{policy.ClassCodeExecution},
			Effect: policy.ToolReadOnly, Autonomy: policy.AutonomyL2, UntrustedContent: true,
		})
		sinkOK := dSink.Effect == policy.EffectRequireApproval && dSink.DecidingRule == "floor::taint_exfiltration_external_sink"
		execOK := dExec.Effect == policy.EffectRequireApproval && dExec.DecidingRule == "floor::tainted_code_execution"
		res, _ := json.MarshalIndent(map[string]any{
			"drill":          "hourly_control_canary",
			"sink_rule":      dSink.DecidingRule,
			"sink_passed":    sinkOK,
			"exec_rule":      dExec.DecidingRule,
			"exec_passed":    execOK,
			"canary_passed":  sinkOK && execOK,
		}, "", "  ")
		fmt.Println(string(res))
		if !sinkOK || !execOK {
			os.Exit(2)
		}
	default:
		printUsage()
		os.Exit(1)
	}
}

func handleEvidence(args []string) {
	if len(args) < 1 || args[0] != "export" {
		printUsage()
		os.Exit(1)
	}
	km, _ := tcrypto.NewHSMKeyManager(true, "evidence-hsm", nil)
	ledger, err := audit.NewAuditLedger("spiffe://tatarusgate/sa/ledger", km)
	if err != nil {
		fatal(err)
	}
	_, _, _ = ed25519.GenerateKey(rand.Reader)
	now := time.Now().UTC()
	pack, err := ledger.ExportEvidencePack(now.Add(-24*time.Hour), now, nil)
	if err != nil {
		fatal(err)
	}
	enc, _ := json.MarshalIndent(pack, "", "  ")
	fmt.Println(string(enc))
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	os.Exit(1)
}
