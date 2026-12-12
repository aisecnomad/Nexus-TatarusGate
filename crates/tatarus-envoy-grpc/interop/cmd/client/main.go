// Command client drives the tatarus-envoy-grpc server the way Envoy does, with a gRPC stack that
// shares no code with it: grpc-go over crypto/tls, and go-control-plane's generated Envoy clients.
//
// The Rust test that runs it (src/path/tests/interop.rs) starts the server over mutual TLS with a
// scripted assembly, writes the development authority's bundle and two workload identities to a
// directory, and runs this program against it. What the program checks is what Envoy relies on:
// that the connection is TLS 1.3 with h2 and the server's SPIFFE ID, that an allow and a refusal
// of a Check mean what ext_authz reads them to mean, that the claim joins a Check to a stream,
// that the answers on a stream carry the header mutation and the replacement body together, and
// that a client that is not an allowed Envoy, a claim that was spent or forged, an oversized
// message and a compressed one are each refused with the status gRPC defines for it.
//
// It prints one line per check, "ok <name>" or "FAIL <name>: <reason>", and a last line with the
// totals, and exits 1 if any check failed. Reasons never contain a credential or a body.
//
// Usage: client -addr 127.0.0.1:PORT -ca ca.pem -cert envoy.pem -key envoy.key \
//
//	-intruder-cert intruder.pem -intruder-key intruder.key -server-name NAME -server-id URI \
//	-now UNIX_SECONDS -minted TOKEN -request-body F -canonical-body F -backend-body F -released-body F
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocfilter "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	procv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	// Where Envoy's ext_authz filter writes its dynamic metadata, and the key the claim is under.
	authzNamespace = "envoy.filters.http.ext_authz"
	claimKey       = "tatarus.claim"
	// Each check gets this long. The server caps what it will wait for, so a hung check is a
	// server that did not keep to its own deadlines.
	patience = 30 * time.Second
	// More than the server's default cap on a Check (256 KiB).
	oversize = 300 * 1024
	// How many governed calls run at once on the one connection.
	parallel = 8
)

var claimShape = regexp.MustCompile(`^[0-9a-f]{32}$`)

// echoShape is what a refusal's dynamic metadata may carry: the token that lets the refusal come
// back through ext_proc. It is never shaped like a claim.
var echoShape = regexp.MustCompile(`^e1\.[0-9a-f]{16}\.[0-9a-f]{64}$`)

type config struct {
	addr, ca, cert, key, serverName, serverID      string
	intruderCert, intruderKey, minted              string
	requestBody, canonicalBody, backendBody, final string
	now                                            int64
}

// bodies are what the scripted assembly on the Rust side is set up to see and to answer with.
type bodies struct {
	request   []byte // what the caller sent
	canonical []byte // what the Engine authorised in its place
	backend   []byte // what the backend answered
	released  []byte // what gate 8 released in its place
}

type env struct {
	cfg      config
	bodies   bodies
	conn     *grpc.ClientConn
	authz    authv3.AuthorizationClient
	proc     procv3.ExternalProcessorClient
	intruder *grpc.ClientConn
}

func main() {
	cfg := config{}
	flag.StringVar(&cfg.addr, "addr", "", "host:port of the server")
	flag.StringVar(&cfg.ca, "ca", "", "PEM bundle of the authority")
	flag.StringVar(&cfg.cert, "cert", "", "PEM chain of the allowed Envoy")
	flag.StringVar(&cfg.key, "key", "", "PEM key of the allowed Envoy")
	flag.StringVar(&cfg.intruderCert, "intruder-cert", "", "PEM chain of a workload that is not an allowed Envoy")
	flag.StringVar(&cfg.intruderKey, "intruder-key", "", "PEM key of that workload")
	flag.StringVar(&cfg.serverName, "server-name", "", "the DNS name in the server's certificate")
	flag.StringVar(&cfg.serverID, "server-id", "", "the SPIFFE ID the server must prove")
	flag.Int64Var(&cfg.now, "now", 0, "the instant the certificates are judged at, in Unix seconds")
	flag.StringVar(&cfg.minted, "minted", "", "the credential the Token Service mints")
	flag.StringVar(&cfg.requestBody, "request-body", "", "file: the caller's request body")
	flag.StringVar(&cfg.canonicalBody, "canonical-body", "", "file: the body the Engine authorises")
	flag.StringVar(&cfg.backendBody, "backend-body", "", "file: the backend's response body")
	flag.StringVar(&cfg.final, "released-body", "", "file: the response body gate 8 releases")
	flag.Parse()

	e, err := setup(cfg)
	if err != nil {
		fmt.Printf("FAIL setup: %v\n", err)
		os.Exit(2)
	}
	defer e.conn.Close()
	defer e.intruder.Close()

	failed, total := 0, 0
	run := func(name string, check func(context.Context, *env) error) {
		total++
		ctx, cancel := context.WithTimeout(context.Background(), patience)
		defer cancel()
		if err := check(ctx, e); err != nil {
			failed++
			fmt.Printf("FAIL %s: %v\n", name, err)
			return
		}
		fmt.Printf("ok %s\n", name)
	}
	run("the_connection_is_tls13_h2_and_the_server_proves_its_spiffe_id", connection)
	run("a_check_admits_and_names_a_claim", checkAdmits)
	run("a_check_that_cannot_be_read_is_denied_in_a_way_envoy_reads_as_a_denial", checkDenies)
	run("a_refusal_comes_back_through_process_and_nothing_else_does", refusalComesBack)
	run("a_governed_call_runs_the_whole_exchange", governedCall)
	run("a_claim_is_good_for_one_stream", claimIsSpent)
	run("a_claim_that_was_never_issued_is_refused", claimIsForged)
	run("a_workload_that_is_not_an_allowed_envoy_is_refused_on_both_methods", intruderRefused)
	run("a_check_over_the_size_cap_is_refused", checkTooLarge)
	run("a_compressed_message_is_refused", compressedRefused)
	run("governed_calls_share_one_connection", concurrentCalls)
	fmt.Printf("checks=%d failed=%d\n", total, failed)
	if failed > 0 {
		os.Exit(1)
	}
}

// ---- Setup ------------------------------------------------------------------------------------

func setup(cfg config) (*env, error) {
	for name, value := range map[string]string{
		"addr": cfg.addr, "ca": cfg.ca, "cert": cfg.cert, "key": cfg.key,
		"intruder-cert": cfg.intruderCert, "intruder-key": cfg.intruderKey,
		"server-name": cfg.serverName, "server-id": cfg.serverID, "minted": cfg.minted,
		"request-body": cfg.requestBody, "canonical-body": cfg.canonicalBody,
		"backend-body": cfg.backendBody, "released-body": cfg.final,
	} {
		if value == "" {
			return nil, fmt.Errorf("-%s is required", name)
		}
	}
	if cfg.now == 0 {
		return nil, errors.New("-now is required")
	}
	e := &env{cfg: cfg}
	for target, path := range map[*[]byte]string{
		&e.bodies.request: cfg.requestBody, &e.bodies.canonical: cfg.canonicalBody,
		&e.bodies.backend: cfg.backendBody, &e.bodies.released: cfg.final,
	} {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		*target = data
	}
	var err error
	if e.conn, err = dial(cfg, cfg.cert, cfg.key); err != nil {
		return nil, err
	}
	if e.intruder, err = dial(cfg, cfg.intruderCert, cfg.intruderKey); err != nil {
		return nil, err
	}
	e.authz = authv3.NewAuthorizationClient(e.conn)
	e.proc = procv3.NewExternalProcessorClient(e.conn)
	return e, nil
}

// dial connects with a workload identity. The server is verified in full by crypto/tls: the chain
// to the authority, the validity period at the instant this client is told, the server-auth key
// usage and the DNS name in the certificate. The SPIFFE ID is checked after the handshake.
func dial(cfg config, certPath, keyPath string) (*grpc.ClientConn, error) {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	bundle, err := os.ReadFile(cfg.ca)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(bundle) {
		return nil, errors.New("the authority bundle holds no certificate")
	}
	now := time.Unix(cfg.now, 0)
	creds := credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{pair},
		RootCAs:      roots,
		ServerName:   cfg.serverName,
		MinVersion:   tls.VersionTLS13,
		// The development authority issues at a fixed instant, so the clock is the one thing this
		// client is told. Nothing else about verification is relaxed.
		Time: func() time.Time { return now },
	})
	return grpc.NewClient(cfg.addr, grpc.WithTransportCredentials(creds))
}

// ---- What Envoy sends -------------------------------------------------------------------------

func header(name, value string) *corev3.HeaderValue {
	return &corev3.HeaderValue{Key: name, RawValue: []byte(value)}
}

// sampleCheck is a Check for a POST to a governed route, as Envoy's ext_authz filter sends one.
func sampleCheck() *authv3.CheckRequest {
	return &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Source: &authv3.AttributeContext_Peer{Principal: "spiffe://acme.example/ns/payments/sa/agent"},
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Id: "req-1", Method: "POST", Path: "/mcp", Host: "payments.example", Scheme: "https",
			Headers: map[string]string{
				":authority":    "payments.example",
				":scheme":       "https",
				"content-type":  "application/json",
				"x-request-id":  "req-1",
				"authorization": "Bearer interop.client.token",
			},
		}},
	}}
}

func metadataFor(claim string) *corev3.Metadata {
	return &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{
		authzNamespace: {Fields: map[string]*structpb.Value{claimKey: structpb.NewStringValue(claim)}},
	}}
}

// firstMessage is the first message of a stream: the request's headers with the claim in the
// metadata the ext_authz filter forwarded, and the body modes the filter is configured with.
func firstMessage(claim string) *procv3.ProcessingRequest {
	return &procv3.ProcessingRequest{
		Request: &procv3.ProcessingRequest_RequestHeaders{RequestHeaders: &procv3.HttpHeaders{
			Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
				header(":method", "POST"),
				header(":path", "/mcp"),
				header(":authority", "payments.example"),
				header(":scheme", "https"),
				header("content-type", "application/json"),
				header("x-request-id", "req-1"),
			}},
		}},
		MetadataContext: metadataFor(claim),
		ProtocolConfig: &procv3.ProtocolConfiguration{
			RequestBodyMode:  extprocfilter.ProcessingMode_BUFFERED,
			ResponseBodyMode: extprocfilter.ProcessingMode_BUFFERED,
		},
	}
}

func requestBody(body []byte) *procv3.ProcessingRequest {
	return &procv3.ProcessingRequest{Request: &procv3.ProcessingRequest_RequestBody{
		RequestBody: &procv3.HttpBody{Body: body, EndOfStream: true}}}
}

func responseHeaders() *procv3.ProcessingRequest {
	return &procv3.ProcessingRequest{Request: &procv3.ProcessingRequest_ResponseHeaders{
		ResponseHeaders: &procv3.HttpHeaders{Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
			header(":status", "200"), header("content-type", "application/json"),
		}}}}}
}

func responseBody(body []byte) *procv3.ProcessingRequest {
	return &procv3.ProcessingRequest{Request: &procv3.ProcessingRequest_ResponseBody{
		ResponseBody: &procv3.HttpBody{Body: body, EndOfStream: true}}}
}

// ---- What the server answers ------------------------------------------------------------------

// admit sends the sample Check and returns the claim it was given.
func (e *env) admit(ctx context.Context) (string, error) {
	response, err := e.authz.Check(ctx, sampleCheck())
	if err != nil {
		return "", fmt.Errorf("Check: %w", err)
	}
	return claimOf(response)
}

func claimOf(response *authv3.CheckResponse) (string, error) {
	// Envoy admits a request exactly when the status code is 0.
	if code := response.GetStatus().GetCode(); code != 0 {
		return "", fmt.Errorf("the Check was refused (code %d)", code)
	}
	ok := response.GetOkResponse()
	if ok == nil {
		return "", errors.New("the Check was allowed without an OK response")
	}
	removed := false
	for _, name := range ok.GetHeadersToRemove() {
		if name == "authorization" {
			removed = true
		}
		if strings.HasPrefix(name, ":") {
			return "", fmt.Errorf("a pseudo-header is asked to be removed: %s", name)
		}
	}
	if !removed {
		return "", errors.New("the caller's credential is not removed from the request")
	}
	if len(ok.GetHeaders()) != 0 {
		return "", errors.New("the allow adds headers to the request")
	}
	claim := response.GetDynamicMetadata().GetFields()[claimKey].GetStringValue()
	if !claimShape.MatchString(claim) {
		return "", fmt.Errorf("the claim is not 32 lowercase hex characters (length %d)", len(claim))
	}
	return claim, nil
}

// answer is one message of the server's, reduced to the part Envoy applies.
type answer struct {
	kind   string
	common *procv3.CommonResponse
}

func classify(response *procv3.ProcessingResponse) answer {
	switch r := response.GetResponse().(type) {
	case *procv3.ProcessingResponse_RequestHeaders:
		return answer{"request_headers", r.RequestHeaders.GetResponse()}
	case *procv3.ProcessingResponse_RequestBody:
		return answer{"request_body", r.RequestBody.GetResponse()}
	case *procv3.ProcessingResponse_ResponseHeaders:
		return answer{"response_headers", r.ResponseHeaders.GetResponse()}
	case *procv3.ProcessingResponse_ResponseBody:
		return answer{"response_body", r.ResponseBody.GetResponse()}
	case *procv3.ProcessingResponse_ImmediateResponse:
		return answer{"immediate_response", nil}
	default:
		return answer{fmt.Sprintf("%T", r), nil}
	}
}

// next reads the next answer and requires it to be of the kind Envoy is waiting for.
func next(stream procv3.ExternalProcessor_ProcessClient, kind string) (*procv3.CommonResponse, error) {
	response, err := stream.Recv()
	if err != nil {
		return nil, fmt.Errorf("waiting for %s: %w", kind, err)
	}
	got := classify(response)
	if got.kind != kind {
		return nil, fmt.Errorf("waiting for %s, got %s", kind, got.kind)
	}
	if got.common == nil {
		return nil, fmt.Errorf("the %s answer has no common response", kind)
	}
	// Any status but CONTINUE ends a message without the later gates having run.
	if got.common.GetStatus() != procv3.CommonResponse_CONTINUE {
		return nil, fmt.Errorf("the %s answer is not CONTINUE", kind)
	}
	return got.common, nil
}

func untouched(common *procv3.CommonResponse) error {
	if m := common.GetHeaderMutation(); len(m.GetSetHeaders()) != 0 || len(m.GetRemoveHeaders()) != 0 {
		return errors.New("the answer mutates headers that it was to leave alone")
	}
	if common.GetBodyMutation() != nil {
		return errors.New("the answer replaces a body that it was to leave alone")
	}
	return nil
}

// setHeader returns the value a mutation sets for a name, and whether it overwrites. A header
// that only appends would leave the caller's own value beside the injected one.
func setHeader(common *procv3.CommonResponse, name string) (value []byte, overwrites bool, found bool) {
	for _, option := range common.GetHeaderMutation().GetSetHeaders() {
		h := option.GetHeader()
		if !strings.EqualFold(h.GetKey(), name) {
			continue
		}
		value = h.GetRawValue()
		if len(value) == 0 {
			value = []byte(h.GetValue())
		}
		return value, option.GetAppendAction() == corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD, true
	}
	return nil, false, false
}

func contains(names []string, wanted string) bool {
	for _, name := range names {
		if strings.EqualFold(name, wanted) {
			return true
		}
	}
	return false
}

// ---- The checks -------------------------------------------------------------------------------

func connection(ctx context.Context, e *env) error {
	var seen peer.Peer
	if _, err := e.authz.Check(ctx, sampleCheck(), grpc.Peer(&seen)); err != nil {
		return err
	}
	info, ok := seen.AuthInfo.(credentials.TLSInfo)
	if !ok {
		return fmt.Errorf("the connection is not TLS (%T)", seen.AuthInfo)
	}
	state := info.State
	if state.Version != tls.VersionTLS13 {
		return fmt.Errorf("TLS version %#x, not 1.3", state.Version)
	}
	if state.NegotiatedProtocol != "h2" {
		return fmt.Errorf("ALPN %q, not h2", state.NegotiatedProtocol)
	}
	if len(state.PeerCertificates) == 0 {
		return errors.New("the server presented no certificate")
	}
	uris := state.PeerCertificates[0].URIs
	if len(uris) != 1 || uris[0].String() != e.cfg.serverID {
		return fmt.Errorf("the server's URI names are %v, not [%s]", uris, e.cfg.serverID)
	}
	return nil
}

func checkAdmits(ctx context.Context, e *env) error {
	claim, err := e.admit(ctx)
	if err != nil {
		return err
	}
	// Spend it, so that no reservation is left waiting for a stream.
	stream, err := e.proc.Process(ctx)
	if err != nil {
		return err
	}
	if err := stream.Send(firstMessage(claim)); err != nil {
		return err
	}
	if _, err := next(stream, "request_headers"); err != nil {
		return err
	}
	return stream.CloseSend()
}

func checkDenies(ctx context.Context, e *env) error {
	// A Check with no attributes says nothing about any request.
	response, err := e.authz.Check(ctx, &authv3.CheckRequest{})
	if err != nil {
		return fmt.Errorf("a refusal is an answer, not a gRPC error: %w", err)
	}
	if response.GetStatus().GetCode() == 0 {
		return errors.New("a Check that cannot be read was allowed: Envoy admits on code 0")
	}
	denied := response.GetDeniedResponse()
	if denied == nil {
		return errors.New("the refusal carries no denied response")
	}
	if denied.GetStatus().GetCode() != 400 {
		return fmt.Errorf("the refusal's HTTP status is %d, not 400", denied.GetStatus().GetCode())
	}
	if _, err := echoOf(response); err != nil {
		return err
	}
	var body struct {
		Reason string `json:"reason"`
		Stage  string `json:"stage"`
	}
	if err := json.Unmarshal([]byte(denied.GetBody()), &body); err != nil {
		return fmt.Errorf("the refusal body is not JSON: %w", err)
	}
	if body.Reason != "malformed_request" || body.Stage == "" {
		return fmt.Errorf("the refusal says %q at %q", body.Reason, body.Stage)
	}
	// Envoy's ext_authz reads the text value of a denial's headers and ignores raw_value, so a
	// header given as raw_value would reach the caller empty.
	for _, option := range denied.GetHeaders() {
		h := option.GetHeader()
		if len(h.GetRawValue()) != 0 {
			return fmt.Errorf("the refusal's %s header is in raw_value, which Envoy's ext_authz does not read", h.GetKey())
		}
		if strings.EqualFold(h.GetKey(), "content-type") && h.GetValue() == "application/json" {
			return nil
		}
	}
	return errors.New("the refusal does not say it is JSON")
}

// echoOf returns the token a refusal carries so that it can come back through ext_proc. The
// metadata of a refusal is that token and nothing else: it is never a claim.
func echoOf(response *authv3.CheckResponse) (string, error) {
	fields := response.GetDynamicMetadata().GetFields()
	if len(fields) != 1 {
		return "", fmt.Errorf("a refusal's dynamic metadata has %d entries, not the one token", len(fields))
	}
	token := fields[claimKey].GetStringValue()
	if claimShape.MatchString(token) {
		return "", errors.New("a refusal hands out a claim")
	}
	if !echoShape.MatchString(token) {
		return "", fmt.Errorf("a refusal's token is not of the form the server makes (%d characters)", len(token))
	}
	return token, nil
}

// refusalComesBack plays Envoy's side of the local reply it makes of a refusal: ext_proc opens a
// stream whose first message is the reply's headers, with the refusal's token in the metadata
// ext_authz gave. The server passes exactly that refusal and nothing else.
func refusalComesBack(ctx context.Context, e *env) error {
	response, err := e.authz.Check(ctx, &authv3.CheckRequest{})
	if err != nil {
		return err
	}
	token, err := echoOf(response)
	if err != nil {
		return err
	}
	denied := response.GetDeniedResponse()
	// The code is an enum, which prints as its name: Envoy makes its :status of the number.
	status := strconv.Itoa(int(denied.GetStatus().GetCode()))
	body := []byte(denied.GetBody())

	open := func(token, status string) (procv3.ExternalProcessor_ProcessClient, error) {
		stream, err := e.proc.Process(ctx)
		if err != nil {
			return nil, err
		}
		first := &procv3.ProcessingRequest{
			Request: &procv3.ProcessingRequest_ResponseHeaders{ResponseHeaders: &procv3.HttpHeaders{
				Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
					header(":status", status), header("content-type", "application/json"),
				}}}},
			MetadataContext: metadataFor(token),
			ProtocolConfig: &procv3.ProtocolConfiguration{
				RequestBodyMode:  extprocfilter.ProcessingMode_BUFFERED,
				ResponseBodyMode: extprocfilter.ProcessingMode_BUFFERED,
			},
		}
		if err := stream.Send(first); err != nil {
			return nil, err
		}
		return stream, nil
	}

	// The refusal itself, as it left: both messages are answered and nothing is changed.
	stream, err := open(token, status)
	if err != nil {
		return err
	}
	common, err := next(stream, "response_headers")
	if err != nil {
		return err
	}
	if err := untouched(common); err != nil {
		return fmt.Errorf("the refusal's headers: %w", err)
	}
	if err := stream.Send(responseBody(body)); err != nil {
		return err
	}
	if common, err = next(stream, "response_body"); err != nil {
		return err
	}
	if err := untouched(common); err != nil {
		return fmt.Errorf("the refusal's body: %w", err)
	}
	if err := stream.CloseSend(); err != nil {
		return err
	}
	if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("the stream of a refusal did not end OK: %v", err)
	}

	// A backend's response under the same token is not passed: Envoy, failing closed, replaces it.
	stream, err = open(token, "200")
	if err != nil {
		return err
	}
	if _, err := next(stream, "response_headers"); err != nil {
		return err
	}
	if err := stream.Send(responseBody([]byte(`{"result":"from a backend"}`))); err != nil {
		return err
	}
	_, err = stream.Recv()
	if err := expectCode(err, codes.PermissionDenied); err != nil {
		return fmt.Errorf("a response that is not the refusal: %w", err)
	}

	// And a response with no token at all is refused before anything is answered.
	stream, err = open("", "200")
	if err != nil {
		return err
	}
	_, err = stream.Recv()
	return expectCode(err, codes.PermissionDenied)
}

// governedCall is one call from the Check to the delivered response.
func governedCall(ctx context.Context, e *env) error {
	claim, err := e.admit(ctx)
	if err != nil {
		return err
	}
	stream, err := e.proc.Process(ctx)
	if err != nil {
		return err
	}
	if err := stream.Send(firstMessage(claim)); err != nil {
		return err
	}
	// The request headers go on to be buffered with the body, untouched.
	common, err := next(stream, "request_headers")
	if err != nil {
		return err
	}
	if err := untouched(common); err != nil {
		return fmt.Errorf("request headers: %w", err)
	}

	// The body: the Engine's, not the caller's, with the credential the Token Service minted.
	if err := stream.Send(requestBody(e.bodies.request)); err != nil {
		return err
	}
	common, err = next(stream, "request_body")
	if err != nil {
		return err
	}
	replacement := common.GetBodyMutation().GetBody()
	if !bytes.Equal(replacement, e.bodies.canonical) {
		return fmt.Errorf("the replacement body is %d bytes and is not the one the Engine authorised (%d bytes)",
			len(replacement), len(e.bodies.canonical))
	}
	credential, overwrites, found := setHeader(common, "authorization")
	switch {
	case !found:
		return errors.New("the released request carries no credential")
	case !overwrites:
		return errors.New("the credential is added beside the caller's, not over it")
	case string(credential) != "Bearer "+e.cfg.minted:
		return errors.New("the released request carries a credential that is not the minted one")
	}
	if contains(common.GetHeaderMutation().GetRemoveHeaders(), "authorization") {
		return errors.New("the credential is set and removed in one mutation")
	}
	if !contains(common.GetHeaderMutation().GetRemoveHeaders(), "x-tatarus-subject") {
		return errors.New("an identity header the caller could forge is not removed")
	}

	// The response: headers go on, and the body gate 8 released replaces the backend's.
	if err := stream.Send(responseHeaders()); err != nil {
		return err
	}
	if common, err = next(stream, "response_headers"); err != nil {
		return err
	}
	if err := stream.Send(responseBody(e.bodies.backend)); err != nil {
		return err
	}
	if common, err = next(stream, "response_body"); err != nil {
		return err
	}
	delivered := common.GetBodyMutation().GetBody()
	if !bytes.Equal(delivered, e.bodies.released) {
		return fmt.Errorf("the delivered body is %d bytes and is not the one gate 8 released (%d bytes)",
			len(delivered), len(e.bodies.released))
	}
	length, overwrites, found := setHeader(common, "content-length")
	if !found || !overwrites || string(length) != fmt.Sprint(len(e.bodies.released)) {
		return errors.New("the delivered response does not carry the length of its new body")
	}
	if !contains(common.GetHeaderMutation().GetRemoveHeaders(), "transfer-encoding") {
		return errors.New("the delivered response keeps the backend's transfer-encoding")
	}

	// The server ends the stream with OK once the answer is out; Envoy then has nothing to wait for.
	if err := stream.CloseSend(); err != nil {
		return err
	}
	if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("the stream did not end cleanly: %v", err)
	}
	return nil
}

func expectCode(err error, want codes.Code) error {
	if err == nil {
		return fmt.Errorf("answered, wanted status %s", want)
	}
	if got := status.Code(err); got != want {
		return fmt.Errorf("status %s, wanted %s (%v)", got, want, err)
	}
	return nil
}

// firstError opens a stream with a claim and returns the error of its first read.
func firstError(ctx context.Context, client procv3.ExternalProcessorClient, claim string) error {
	stream, err := client.Process(ctx)
	if err != nil {
		return err
	}
	if err := stream.Send(firstMessage(claim)); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	_, err = stream.Recv()
	return err
}

func claimIsSpent(ctx context.Context, e *env) error {
	claim, err := e.admit(ctx)
	if err != nil {
		return err
	}
	stream, err := e.proc.Process(ctx)
	if err != nil {
		return err
	}
	if err := stream.Send(firstMessage(claim)); err != nil {
		return err
	}
	if _, err := next(stream, "request_headers"); err != nil {
		return err
	}
	if err := expectCode(firstError(ctx, e.proc, claim), codes.PermissionDenied); err != nil {
		return fmt.Errorf("a replay: %w", err)
	}
	// The stream that did open is undisturbed.
	if err := stream.Send(requestBody(e.bodies.request)); err != nil {
		return err
	}
	if _, err := next(stream, "request_body"); err != nil {
		return err
	}
	return stream.CloseSend()
}

func claimIsForged(ctx context.Context, e *env) error {
	for _, claim := range []string{
		"0123456789abcdef0123456789abcdef", // well formed, never issued
		"",
		strings.Repeat("z", 32),
		strings.Repeat("a", 31),
		strings.Repeat("a", 33),
	} {
		if err := expectCode(firstError(ctx, e.proc, claim), codes.PermissionDenied); err != nil {
			return fmt.Errorf("claim of length %d: %w", len(claim), err)
		}
	}
	return nil
}

func intruderRefused(ctx context.Context, e *env) error {
	// The intruder's certificate is valid and in the trust domain, so the handshake succeeds; what
	// it is refused for is who it is.
	_, err := authv3.NewAuthorizationClient(e.intruder).Check(ctx, sampleCheck())
	if err := expectCode(err, codes.PermissionDenied); err != nil {
		return fmt.Errorf("Check: %w", err)
	}
	// And it cannot spend a claim an Envoy was given.
	claim, err := e.admit(ctx)
	if err != nil {
		return err
	}
	err = firstError(ctx, procv3.NewExternalProcessorClient(e.intruder), claim)
	if err := expectCode(err, codes.PermissionDenied); err != nil {
		return fmt.Errorf("Process: %w", err)
	}
	// The refusal came before the claim was looked at, so the Envoy can still use it.
	return redeem(ctx, e.proc, claim)
}

// redeem opens a stream with a claim and requires the answer to its first message.
func redeem(ctx context.Context, client procv3.ExternalProcessorClient, claim string) error {
	stream, err := client.Process(ctx)
	if err != nil {
		return err
	}
	if err := stream.Send(firstMessage(claim)); err != nil {
		return err
	}
	if _, err := next(stream, "request_headers"); err != nil {
		return fmt.Errorf("the Envoy's claim was spent by the intruder: %w", err)
	}
	return stream.CloseSend()
}

func checkTooLarge(ctx context.Context, e *env) error {
	request := sampleCheck()
	request.Attributes.Request.Http.Headers["x-padding"] = strings.Repeat("a", oversize)
	_, err := e.authz.Check(ctx, request)
	return expectCode(err, codes.ResourceExhausted)
}

func compressedRefused(ctx context.Context, e *env) error {
	_, err := e.authz.Check(ctx, sampleCheck(), grpc.UseCompressor(gzip.Name))
	return expectCode(err, codes.Unimplemented)
}

func concurrentCalls(ctx context.Context, e *env) error {
	var wg sync.WaitGroup
	failures := make([]error, parallel)
	for i := range failures {
		wg.Add(1)
		go func() {
			defer wg.Done()
			failures[i] = governedCall(ctx, e)
		}()
	}
	wg.Wait()
	for i, err := range failures {
		if err != nil {
			return fmt.Errorf("call %d of %d: %w", i+1, parallel, err)
		}
	}
	return nil
}
