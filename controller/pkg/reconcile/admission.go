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
	// EngineDeadlineMS is the Engine policy and schema evaluation deadline: 20 ms.
	EngineDeadlineMS uint64 = 20
	// FastPathDeadlineMS is the fast-path inspection deadline (MODE-077): 250 ms.
	FastPathDeadlineMS uint64 = 250
	// TokenExchangeDeadlineMS is the Gate 7 Token Service exchange deadline (MODE-086): 250 ms.
	TokenExchangeDeadlineMS uint64 = 250
	// InlineDeepPathDeadlineMS is the inline deep-path inspection deadline (MODE-078): 1,000 ms.
	InlineDeepPathDeadlineMS uint64 = 1000
	// HoldDeadlineMS is the hold-mode deep-path inspection deadline: 2,000 ms.
	HoldDeadlineMS uint64 = 2000
	// EnvoyDefaultMessageTimeoutMS is Envoy's unsafe default ext_proc timeout (MODE-079): 200 ms.
	EnvoyDefaultMessageTimeoutMS uint64 = 200
	// MinEnvoyMajor is the minimum supported unmodified Envoy major version (MODE-074).
	MinEnvoyMajor uint16 = 1
	// MinEnvoyMinor is the minimum supported unmodified Envoy minor version (MODE-074).
	MinEnvoyMinor uint16 = 40
)

// EnvoyVersion identifies an unmodified Envoy proxy version (MODE-074).
type EnvoyVersion struct {
	Major uint16 `json:"major"`
	Minor uint16 `json:"minor"`
	Patch uint16 `json:"patch"`
}

// IsSupported reports whether v meets MODE-074 (Envoy 1.40.0 or later).
func (v EnvoyVersion) IsSupported() bool {
	return v.Major > MinEnvoyMajor || (v.Major == MinEnvoyMajor && v.Minor >= MinEnvoyMinor)
}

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

// HeaderMode represents the configured Envoy ext_proc header processing mode
// (CC-SWARM-004, MODE-076, MODE-081).
type HeaderMode string

const (
	// HeaderModeSend sends headers to ext_proc for inspection and policy enforcement.
	HeaderModeSend HeaderMode = "send"
	// HeaderModeSkip skips ext_proc header processing and is forbidden on governed routes.
	HeaderModeSkip HeaderMode = "skip"
)

// TrailerMode represents the configured Envoy ext_proc trailer processing mode
// (CC-SWARM-004).
type TrailerMode string

const (
	// TrailerModeSend sends trailers to ext_proc so full-duplex held bodies cannot bypass inspection.
	TrailerModeSend TrailerMode = "send"
	// TrailerModeSkip skips trailer processing; forbidden on governed full-duplex routes.
	TrailerModeSkip TrailerMode = "skip"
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

// UntrustedHeadersStrippedAtEdge lists exact headers Envoy must unconditionally
// remove before forwarding upstream (MODE-087, OBS-126, SEAM-3, TG-AUD-002, AG-AUD-019).
var UntrustedHeadersStrippedAtEdge = []string{
	"authorization",
	"proxy-authorization",
	"dpop",
	"baggage",
	"forwarded",
	"x-forwarded",
	"x-forwarded-client-cert",
	"x-forwarded-for",
	"x-forwarded-host",
	"x-forwarded-proto",
	"x-forwarded-user",
	"x-forwarded-email",
	"x-real-ip",
	"x-client-ip",
	"x-cluster-client-ip",
	"x-original-forwarded-for",
	"x-originating-ip",
	"true-client-ip",
	"cf-connecting-ip",
	"x-client-cert",
	"x-ssl-client-cert",
	"ssl-client-cert",
	"x-original-url",
	"x-rewrite-url",
	"x-http-method-override",
	"x-http-method",
	"x-method-override",
	"x-tatarus-subject",
	"x-tatarus-spiffe-id",
	"x-tatarus-actor",
	"x-tatarus-txn",
	"x-tatarus-zone",
	"x-tatarus-taint",
	"x-tatarus-approved",
	"x-tatarus-approval-ticket",
	"x-tatarus-expected-preview-digest",
	"x-tatarus-operation-id",
	"x-tatarus-trace-id",
	"mcp-method",
	"mcp-name",
	"mcp-protocol-version",
	"mcp-session-id",
}

// UntrustedHeaderPrefixesStrippedAtEdge lists header prefixes stripped at the
// Envoy edge so callers cannot spoof internal TatarusGate, partner-signature,
// proxy-forwarding, or mirrored MCP headers (x-tatarus-*, x-forwarded-*, x-envoy-*, mcp-*).
var UntrustedHeaderPrefixesStrippedAtEdge = []string{
	"x-tatarus-",
	"x-tatarus-partner-",
	"x-forwarded-",
	"x-envoy-",
	"mcp-",
}

// foldEdgeHeaderName matches tatarus-envoy fold_header_name: ASCII letters
// lowercased, every run of other bytes turned into one '-', separators at
// either end dropped, and any leading CGI "http-" removed (TG-AUD-002).
func foldEdgeHeaderName(name string) string {
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range strings.TrimSpace(name) {
		switch {
		case r >= 'A' && r <= 'Z':
			b.WriteByte(byte(r - 'A' + 'a'))
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
		default:
			if b.Len() > 0 && !strings.HasSuffix(b.String(), "-") {
				b.WriteByte('-')
			}
		}
	}
	folded := strings.TrimRight(b.String(), "-")
	for strings.HasPrefix(folded, "http-") {
		folded = strings.TrimPrefix(folded, "http-")
	}
	return folded
}

// IsUntrustedEdgeHeader reports whether header name must be stripped at the
// Envoy edge under UntrustedHeadersStrippedAtEdge, UntrustedHeaderPrefixesStrippedAtEdge,
// or separator-folded and CGI-prefixed spellings matching tatarus-envoy (TG-AUD-002).
func IsUntrustedEdgeHeader(name string) bool {
	folded := foldEdgeHeaderName(name)
	if folded == "" {
		return false
	}
	compact := strings.ReplaceAll(folded, "-", "")
	if compact == "authorization" || compact == "proxyauthorization" || compact == "dpop" {
		return true
	}
	for _, h := range UntrustedHeadersStrippedAtEdge {
		if folded == h {
			return true
		}
	}
	for _, prefix := range UntrustedHeaderPrefixesStrippedAtEdge {
		stem := strings.TrimRight(prefix, "-")
		if strings.HasPrefix(folded, prefix) || folded == stem {
			return true
		}
	}
	return false
}

// RouteSpec is the Gateway API / CRD desired specification for a governed route.
type RouteSpec struct {
	Namespace                   string
	Name                        string
	Host                        string
	PathPrefix                  string
	BackendName                 string
	Class                       RouteClass
	EnvoyVersion                EnvoyVersion
	UseInlineDeepPath           bool
	UseHoldMode                 bool
	RequestHeaderMode           HeaderMode
	BodyMode                    BodyMode
	RequestTrailerMode          TrailerMode
	ResponseHeaderMode          HeaderMode
	ResponseBodyMode            BodyMode
	ResponseTrailerMode         TrailerMode
	ServerHoldsBodyUntilChecked bool
	// MessageTimeoutMS is the explicit Envoy ext_proc per-message timeout.
	// Zero means Envoy's unsafe 200 ms default was inherited (MODE-079).
	MessageTimeoutMS               uint64
	ExtAuthzFailureModeAllow       bool
	ExtProcFailureModeAllow        bool
	ObservabilityMode              bool
	AllowModeOverride              bool
	DisableExtAuthzOverride        bool
	DisableExtProcOverride         bool
	PerRouteProcessingModeOverride bool
	StripInboundAuthorization      bool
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
	Namespace                      string       `json:"namespace"`
	Name                           string       `json:"name"`
	Host                           string       `json:"host"`
	PathPrefix                     string       `json:"path_prefix"`
	BackendCluster                 string       `json:"backend_cluster"`
	RouteClass                     string       `json:"route_class"`
	EnvoyVersion                   EnvoyVersion `json:"envoy_version"`
	ExtAuthzFailureModeAllow       bool         `json:"ext_authz_failure_mode_allow"`
	ExtProcFailureModeAllow        bool         `json:"ext_proc_failure_mode_allow"`
	AllowModeOverride              bool         `json:"allow_mode_override"`
	PerRouteProcessingModeOverride bool         `json:"per_route_processing_mode_override"`
	RequestHeaderMode              HeaderMode   `json:"request_header_mode"`
	BodyMode                       BodyMode     `json:"body_mode"`
	RequestTrailerMode             TrailerMode  `json:"request_trailer_mode"`
	ResponseHeaderMode             HeaderMode   `json:"response_header_mode"`
	ResponseBodyMode               BodyMode     `json:"response_body_mode"`
	ResponseTrailerMode            TrailerMode  `json:"response_trailer_mode"`
	ObservabilityMode              bool         `json:"observability_mode"`
	UseInlineDeepPath              bool         `json:"use_inline_deep_path"`
	UseHoldMode                    bool         `json:"use_hold_mode"`
	MessageTimeoutMS               uint64       `json:"message_timeout_ms"`
	RequestHeadersToRemove         []string     `json:"request_headers_to_remove"`
	RequestHeaderPrefixesToRemove  []string     `json:"request_header_prefixes_to_remove"`
}

// RequiredInspectionDeadlineMS returns the sum of inspection and exchange
// deadlines an explicit buffered message timeout must exceed without hold mode:
// Engine (20 ms) + FastPath (250 ms) + TokenExchange (250 ms) = 520 ms,
// plus InlineDeepPath (1,000 ms) = 1,520 ms when enabled (MODE-077..079).
func RequiredInspectionDeadlineMS(useInlineDeepPath bool) uint64 {
	return RequiredRouteDeadlineMS(useInlineDeepPath, false)
}

// RequiredRouteDeadlineMS returns the full deadline floor (520 / 1520 / 2520 /
// 3520 ms) aligned with tatarus-envoy::config::required_route_deadline (MODE-077..079).
func RequiredRouteDeadlineMS(useInlineDeepPath, useHoldMode bool) uint64 {
	total := EngineDeadlineMS + FastPathDeadlineMS + TokenExchangeDeadlineMS
	if useInlineDeepPath {
		total += InlineDeepPathDeadlineMS
	}
	if useHoldMode {
		total += HoldDeadlineMS
	}
	return total
}

// ValidateAndEmitEnvoyRoute validates a governed RouteSpec against all
// fail-closed Envoy boundary invariants (MODE-074, MODE-079..083, MODE-087) and Registry
// registration rules (RMP-051). If any violation exists, it returns a nil
// route and the complete list of violations.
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

	// MODE-074: unmodified Envoy version must be 1.40.0 or later.
	if !spec.EnvoyVersion.IsSupported() {
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-074",
			Field:       "envoy_version",
			Message:     fmt.Sprintf("Envoy version %d.%d.%d is below minimum %d.%d.0", spec.EnvoyVersion.Major, spec.EnvoyVersion.Minor, spec.EnvoyVersion.Patch, MinEnvoyMajor, MinEnvoyMinor),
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

	// MODE-083: no per-route override may disable either filter or weaken processing_mode.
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
	if spec.PerRouteProcessingModeOverride {
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-083",
			Field:       "per_route_processing_mode_override",
			Message:     "per-route ExtProcPerRoute processing_mode overrides are forbidden on governed routes",
		})
	}

	// MODE-076, MODE-081, MODE-082: request AND response header/body/trailer modes,
	// observability mode, and allow_mode_override invariants (CC-SWARM-004).
	if spec.ObservabilityMode {
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-082",
			Field:       "observability_mode",
			Message:     "observability_mode is forbidden on governed routes",
		})
	}
	if spec.AllowModeOverride {
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-082",
			Field:       "allow_mode_override",
			Message:     "allow_mode_override=true is forbidden on governed routes",
		})
	}
	if spec.RequestHeaderMode != HeaderModeSend {
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-081",
			Field:       "request_header_mode",
			Message:     fmt.Sprintf("request_header_mode must be %q on governed routes, got %q", HeaderModeSend, spec.RequestHeaderMode),
		})
	}
	if spec.ResponseHeaderMode != HeaderModeSend {
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-076",
			Field:       "response_header_mode",
			Message:     fmt.Sprintf("response_header_mode must be %q on governed routes so Gate 8 cannot be bypassed, got %q", HeaderModeSend, spec.ResponseHeaderMode),
		})
	}

	reqFullDuplex := false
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
			reqFullDuplex = true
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

	respFullDuplex := false
	switch spec.ResponseBodyMode {
	case BodyModeBuffered:
	case BodyModeFullDuplexStreamed:
		if !spec.ServerHoldsBodyUntilChecked {
			violations = append(violations, AdmissionViolation{
				Requirement: "MODE-081",
				Field:       "server_holds_body_until_checked",
				Message:     "full_duplex_streamed response_body_mode requires server_holds_body_until_checked=true",
			})
		} else {
			respFullDuplex = true
		}
	case BodyModeStreamed, BodyModeBufferedPartial, BodyModeNone:
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-082",
			Field:       "response_body_mode",
			Message:     fmt.Sprintf("response_body_mode %q is forbidden on governed routes (Gate 8 bypass)", spec.ResponseBodyMode),
		})
	default:
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-082",
			Field:       "response_body_mode",
			Message:     "response_body_mode must be explicitly set to buffered or full_duplex_streamed",
		})
	}

	switch spec.RequestTrailerMode {
	case TrailerModeSend:
	case "", TrailerModeSkip:
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-081",
			Field:       "request_trailer_mode",
			Message:     fmt.Sprintf("request_trailer_mode must be explicitly set to %q on governed routes, got %q", TrailerModeSend, spec.RequestTrailerMode),
		})
	default:
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-082",
			Field:       "request_trailer_mode",
			Message:     fmt.Sprintf("unrecognized request_trailer_mode %q", spec.RequestTrailerMode),
		})
	}

	switch spec.ResponseTrailerMode {
	case TrailerModeSend:
	case "", TrailerModeSkip:
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-081",
			Field:       "response_trailer_mode",
			Message:     fmt.Sprintf("response_trailer_mode must be explicitly set to %q on governed routes, got %q", TrailerModeSend, spec.ResponseTrailerMode),
		})
	default:
		violations = append(violations, AdmissionViolation{
			Requirement: "MODE-082",
			Field:       "response_trailer_mode",
			Message:     fmt.Sprintf("unrecognized response_trailer_mode %q", spec.ResponseTrailerMode),
		})
	}

	// MODE-079: explicit message_timeout above summed deadlines unless both directions are full-duplex streamed.
	if !(reqFullDuplex && respFullDuplex) {
		required := RequiredRouteDeadlineMS(spec.UseInlineDeepPath, spec.UseHoldMode)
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

	removed := make([]string, len(UntrustedHeadersStrippedAtEdge))
	copy(removed, UntrustedHeadersStrippedAtEdge)
	removedPrefixes := make([]string, len(UntrustedHeaderPrefixesStrippedAtEdge))
	copy(removedPrefixes, UntrustedHeaderPrefixesStrippedAtEdge)

	return &EnvoyXdsRoute{
		Namespace:                      spec.Namespace,
		Name:                           spec.Name,
		Host:                           strings.ToLower(spec.Host),
		PathPrefix:                     spec.PathPrefix,
		BackendCluster:                 "tatarus_" + spec.BackendName,
		RouteClass:                     string(spec.Class),
		EnvoyVersion:                   spec.EnvoyVersion,
		ExtAuthzFailureModeAllow:       false,
		ExtProcFailureModeAllow:        false,
		AllowModeOverride:              false,
		PerRouteProcessingModeOverride: false,
		RequestHeaderMode:              HeaderModeSend,
		BodyMode:                       spec.BodyMode,
		RequestTrailerMode:             TrailerModeSend,
		ResponseHeaderMode:             HeaderModeSend,
		ResponseBodyMode:               spec.ResponseBodyMode,
		ResponseTrailerMode:            TrailerModeSend,
		ObservabilityMode:              false,
		UseInlineDeepPath:              spec.UseInlineDeepPath,
		UseHoldMode:                    spec.UseHoldMode,
		MessageTimeoutMS:               spec.MessageTimeoutMS,
		RequestHeadersToRemove:         removed,
		RequestHeaderPrefixesToRemove:  removedPrefixes,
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
