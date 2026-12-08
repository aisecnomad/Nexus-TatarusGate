// Package reconcile implements the off-path Go Kubernetes/Gateway API control
// plane reconciler for Nexus TatarusGate (ADR-M001 / Phase 2).
//
// Invariants enforced by this package:
//   - Never signs anything and holds no signing keys (signing lives in Rust).
//   - Never defines canonical JSON bytes (RFC 8785 lives in Rust).
//   - Strictly off the request path (produces validated xDS route config and
//     reconciles cluster state; makes zero per-request enforcement decisions).
//   - Zero dependencies outside the Go standard library.
package reconcile

import (
	"fmt"
	"strings"
)

const (
	// FastPathDeadlineMS is the fast-path inspection deadline (MODE-077): 250 ms.
	FastPathDeadlineMS uint64 = 250
	// InlineDeepPathDeadlineMS is the inline deep-path inspection deadline (MODE-078): 1,000 ms.
	InlineDeepPathDeadlineMS uint64 = 1000
	// EnvoyDefaultMessageTimeoutMS is Envoy's unsafe default ext_proc timeout (MODE-079): 200 ms.
	EnvoyDefaultMessageTimeoutMS uint64 = 200
)

// BodyMode represents the configured Envoy ext_proc body processing mode (MODE-081, MODE-082).
type BodyMode string

const (
	// BodyModeBuffered buffers the full request and response body before forwarding (MODE-081).
	BodyModeBuffered BodyMode = "buffered"
	// BodyModeFullDuplexStreamed uses full-duplex streaming; permitted ONLY when
	// ServerHoldsBodyUntilChecked is true (MODE-081).
	BodyModeFullDuplexStreamed BodyMode = "full_duplex_streamed"
	// BodyModeStreamed is forbidden plain streamed mode (MODE-082).
	BodyModeStreamed BodyMode = "streamed"
	// BodyModeBufferedPartial is forbidden partial buffering mode (MODE-082).
	BodyModeBufferedPartial BodyMode = "buffered_partial"
	// BodyModeNone disables body processing and is forbidden on governed routes.
	BodyModeNone BodyMode = "none"
)

// RouteClass identifies the governed route traffic class.
type RouteClass string

const (
	// RouteClassMCP governs Model Context Protocol tool routes.
	RouteClassMCP RouteClass = "mcp"
	// RouteClassLLM governs LLM provider routes.
	RouteClassLLM RouteClass = "llm"
	// RouteClassA2A governs Agent-to-Agent routes.
	RouteClassA2A RouteClass = "a2a"
)

// untrustedHeadersStrippedAtEdge is unexported so callers cannot mutate the
// global policy (F102-8). Matches crates/tatarus-envoy/src/headers.rs
// STRIPPED_UNTRUSTED_HEADERS exactly (TG-AUD-002).
var untrustedHeadersStrippedAtEdge = []string{
	"authorization",
	"proxy-authorization",
	"baggage",
	"tracestate",
	"forwarded",
	"x-forwarded",
	"x-forwarded-client-cert",
	"x-forwarded-for",
	"x-forwarded-host",
	"x-forwarded-proto",
	"x-forwarded-port",
	"x-forwarded-prefix",
	"x-forwarded-user",
	"x-forwarded-email",
	"x-forwarded-groups",
	"x-real-ip",
	"x-client-ip",
	"x-cluster-client-ip",
	"x-originating-ip",
	"x-original-forwarded-for",
	"x-original-url",
	"x-rewrite-url",
	"true-client-ip",
	"cf-connecting-ip",
	"x-client-cert",
	"x-ssl-client-cert",
	"ssl-client-cert",
	"x-tatarus-spiffe-id",
	"x-tatarus-actor",
	"x-tatarus-approval-ticket",
	"x-tatarus-subject",
	"x-tatarus-txn",
	"x-tatarus-zone",
	"x-tatarus-taint",
	"x-tatarus-approved",
	"x-tatarus-operation-id",
	"x-tatarus-trace-id",
}

// untrustedHeaderPrefixes mirrors STRIPPED_UNTRUSTED_PREFIXES in
// crates/tatarus-envoy/src/headers.rs and crates/tatarus-net (TG-AUD-002).
var untrustedHeaderPrefixes = []string{
	"x-tatarus-",
	"x-forwarded-",
	"x-envoy-",
}

// UntrustedHeadersStrippedAtEdge returns a defensive copy of the exact list of
// client-supplied headers Envoy must unconditionally strip at the edge
// (MODE-087, F102-8, TG-AUD-002).
func UntrustedHeadersStrippedAtEdge() []string {
	out := make([]string, len(untrustedHeadersStrippedAtEdge))
	copy(out, untrustedHeadersStrippedAtEdge)
	return out
}

// UntrustedHeaderPrefixes returns a defensive copy of the header prefixes Envoy
// must unconditionally strip from untrusted inbound requests (TG-AUD-002).
func UntrustedHeaderPrefixes() []string {
	out := make([]string, len(untrustedHeaderPrefixes))
	copy(out, untrustedHeaderPrefixes)
	return out
}

// RouteSpec is the Gateway API / CRD desired specification for a governed route.
type RouteSpec struct {
	Namespace                   string
	Name                        string
	Host                        string
	PathPrefix                  string
	BackendName                 string
	Class                       RouteClass
	UseInlineDeepPath           bool
	BodyMode                    BodyMode
	ServerHoldsBodyUntilChecked bool
	// MessageTimeoutMS is the explicit Envoy ext_proc per-message timeout.
	// Zero means Envoy's unsafe 200 ms default was inherited (MODE-079).
	MessageTimeoutMS          uint64
	ExtAuthzFailureModeAllow  bool
	ExtProcFailureModeAllow   bool
	ObservabilityMode         bool
	DisableExtAuthzOverride   bool
	DisableExtProcOverride    bool
	StripInboundAuthorization bool
}

// AdmissionViolation describes one fail-closed configuration violation that
// prevented a route from being admitted into Envoy xDS config.
type AdmissionViolation struct {
	Requirement string
	Field       string
	Message     string
}

func (v AdmissionViolation) Error() string {
	return fmt.Sprintf("[%s] %s: %s", v.Requirement, v.Field, v.Message)
}

// EnvoyXdsRoute is the validated, fail-closed Envoy route configuration emitted
// by the controller only after all admission checks pass.
type EnvoyXdsRoute struct {
	Namespace                     string   `json:"namespace"`
	Name                          string   `json:"name"`
	Host                          string   `json:"host"`
	PathPrefix                    string   `json:"path_prefix"`
	BackendCluster                string   `json:"backend_cluster"`
	RouteClass                    string   `json:"route_class"`
	ExtAuthzFailureModeAllow      bool     `json:"ext_authz_failure_mode_allow"`
	ExtProcFailureModeAllow       bool     `json:"ext_proc_failure_mode_allow"`
	BodyMode                      BodyMode `json:"body_mode"`
	ObservabilityMode             bool     `json:"observability_mode"`
	MessageTimeoutMS              uint64   `json:"message_timeout_ms"`
	RequestHeadersToRemove        []string `json:"request_headers_to_remove"`
	RequestHeaderPrefixesToRemove []string `json:"request_header_prefixes_to_remove"`
	RejectHeadersWithUnderscores  bool     `json:"reject_headers_with_underscores"`
	NormalizePath                 bool     `json:"normalize_path"`
	ForwardClientCertSanitize     bool     `json:"forward_client_cert_sanitize"`
}

func cloneEnvoyRoute(r EnvoyXdsRoute) EnvoyXdsRoute {
	cp := r
	if r.RequestHeadersToRemove != nil {
		cp.RequestHeadersToRemove = make([]string, len(r.RequestHeadersToRemove))
		copy(cp.RequestHeadersToRemove, r.RequestHeadersToRemove)
	}
	if r.RequestHeaderPrefixesToRemove != nil {
		cp.RequestHeaderPrefixesToRemove = make([]string, len(r.RequestHeaderPrefixesToRemove))
		copy(cp.RequestHeaderPrefixesToRemove, r.RequestHeaderPrefixesToRemove)
	}
	return cp
}

// RequiredInspectionDeadlineMS returns the sum of inspection deadlines an
// explicit buffered message timeout must exceed (MODE-077..079).
func RequiredInspectionDeadlineMS(useInlineDeepPath bool) uint64 {
	if useInlineDeepPath {
		return FastPathDeadlineMS + InlineDeepPathDeadlineMS
	}
	return FastPathDeadlineMS
}

// ValidateAndEmitEnvoyRoute validates a governed RouteSpec against all
// fail-closed Envoy boundary invariants (MODE-079..083, MODE-087, TG-AUD-002)
// and Registry registration rules (RMP-051). If any violation exists, it
// returns a nil route and the complete list of violations.
func ValidateAndEmitEnvoyRoute(spec RouteSpec, activeBackends map[string]bool) (*EnvoyXdsRoute, []AdmissionViolation) {
	var violations []AdmissionViolation

	if !isSafeLabel(spec.Namespace) {
		violations = append(violations, AdmissionViolation{
			Requirement: "RMP-051",
			Field:       "namespace",
			Message:     "namespace must be a non-empty RFC 1123 label",
		})
	}
	if !isSafeLabel(spec.Name) {
		violations = append(violations, AdmissionViolation{
			Requirement: "RMP-051",
			Field:       "name",
			Message:     "route name must be a non-empty RFC 1123 label",
		})
	}
	if !isSafeHost(spec.Host) {
		violations = append(violations, AdmissionViolation{
			Requirement: "RMP-051",
			Field:       "host",
			Message:     "host must be a valid non-wildcard DNS hostname without control characters",
		})
	}
	if !isSafePathPrefix(spec.PathPrefix) {
		violations = append(violations, AdmissionViolation{
			Requirement: "RMP-051",
			Field:       "path_prefix",
			Message:     "path_prefix must begin with '/', contain no '..' or control characters",
		})
	}
	if !isSafeLabel(spec.BackendName) || !activeBackends[spec.BackendName] {
		violations = append(violations, AdmissionViolation{
			Requirement: "RMP-051",
			Field:       "backend_name",
			Message:     "target backend is not registered and active in the signed Registry",
		})
	}
	switch spec.Class {
	case RouteClassMCP, RouteClassLLM, RouteClassA2A:
	default:
		violations = append(violations, AdmissionViolation{
			Requirement: "RMP-051",
			Field:       "class",
			Message:     "route class must be mcp, llm, or a2a",
		})
	}

	// MODE-080: both filters must fail closed.
	if spec.ExtAuthzFailureModeAllow {
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-080",
			Field:       "ext_authz_failure_mode_allow",
			Message:     "ext_authz failure_mode_allow must be false",
		})
	}
	if spec.ExtProcFailureModeAllow {
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-080",
			Field:       "ext_proc_failure_mode_allow",
			Message:     "ext_proc failure_mode_allow must be false",
		})
	}

	// MODE-083: no per-route override may disable either filter.
	if spec.DisableExtAuthzOverride {
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-083",
			Field:       "disable_ext_authz_override",
			Message:     "per-route disable of ext_authz is forbidden",
		})
	}
	if spec.DisableExtProcOverride {
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-083",
			Field:       "disable_ext_proc_override",
			Message:     "per-route disable of ext_proc is forbidden",
		})
	}

	// MODE-081, MODE-082: body mode & observability mode invariants.
	if spec.ObservabilityMode {
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-082",
			Field:       "observability_mode",
			Message:     "observability_mode is forbidden on governed routes",
		})
	}
	usesFullDuplex := false
	switch spec.BodyMode {
	case BodyModeBuffered:
	case BodyModeFullDuplexStreamed:
		if !spec.ServerHoldsBodyUntilChecked {
			violations = append(violations, AdmissionViolation{
				Requirement: "MODE-081",
				Field:       "server_holds_body_until_checked",
				Message:     "full_duplex_streamed requires server_holds_body_until_checked=true",
			})
		} else {
			usesFullDuplex = true
		}
	case BodyModeStreamed, BodyModeBufferedPartial, BodyModeNone:
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-082",
			Field:       "body_mode",
			Message:     fmt.Sprintf("body_mode %q is forbidden on governed routes", spec.BodyMode),
		})
	default:
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-082",
			Field:       "body_mode",
			Message:     "unrecognized body_mode",
		})
	}

	// MODE-079: explicit message_timeout above summed deadlines unless full-duplex streamed.
	if !usesFullDuplex {
		required := RequiredInspectionDeadlineMS(spec.UseInlineDeepPath)
		if spec.MessageTimeoutMS == 0 {
			violations = append(violations, AdmissionViolation{
				Requirement: "MODE-079",
				Field:       "message_timeout_ms",
				Message:     fmt.Sprintf("must set explicit message_timeout_ms > %d (cannot inherit Envoy 200 ms default)", required),
			})
		} else if spec.MessageTimeoutMS <= required {
			violations = append(violations, AdmissionViolation{
				Requirement: "MODE-079",
				Field:       "message_timeout_ms",
				Message:     fmt.Sprintf("message_timeout_ms %d must exceed the selected inspection deadlines (%d ms)", spec.MessageTimeoutMS, required),
			})
		}
	}

	// MODE-087: Envoy's own config must unconditionally strip inbound Authorization.
	if !spec.StripInboundAuthorization {
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-087",
			Field:       "strip_inbound_authorization",
			Message:     "Envoy route config must strip inbound Authorization unconditionally",
		})
	}

	if len(violations) > 0 {
		return nil, violations
	}

	return &EnvoyXdsRoute{
		Namespace:                     spec.Namespace,
		Name:                          spec.Name,
		Host:                          strings.ToLower(spec.Host),
		PathPrefix:                    spec.PathPrefix,
		BackendCluster:                "tatarus_" + spec.BackendName,
		RouteClass:                    string(spec.Class),
		ExtAuthzFailureModeAllow:      false,
		ExtProcFailureModeAllow:       false,
		BodyMode:                      spec.BodyMode,
		ObservabilityMode:             false,
		MessageTimeoutMS:              spec.MessageTimeoutMS,
		RequestHeadersToRemove:        UntrustedHeadersStrippedAtEdge(),
		RequestHeaderPrefixesToRemove: UntrustedHeaderPrefixes(),
		RejectHeadersWithUnderscores:  true,
		NormalizePath:                 true,
		ForwardClientCertSanitize:     true,
	}, nil
}

func isSafeLabel(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		isDash := c == '-' && i > 0 && i < len(s)-1
		if !isLower && !isDigit && !isDash {
			return false
		}
	}
	return true
}

func isSafeHost(s string) bool {
	if len(s) == 0 || len(s) > 253 || strings.Contains(s, "*") {
		return false
	}
	labels := strings.Split(strings.ToLower(s), ".")
	for _, lbl := range labels {
		if !isSafeLabel(lbl) {
			return false
		}
	}
	return true
}

func isSafePathPrefix(s string) bool {
	if len(s) == 0 || len(s) > 256 || !strings.HasPrefix(s, "/") {
		return false
	}
	if strings.Contains(s, "..") || strings.Contains(s, "//") || strings.Contains(s, "\\") {
		return false
	}
	if strings.ContainsAny(s, "%?#;") || strings.Contains(s, "/./") || strings.HasSuffix(s, "/.") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7F {
			return false
		}
	}
	return true
}
