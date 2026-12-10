// Command golden writes the golden vectors the Rust tests of tatarus-envoy-grpc check against.
//
// Every vector is the deterministic protobuf encoding, made by the Go implementation that
// go-control-plane's Envoy messages are generated for, of a message built here from the
// generated types. The Rust crate decodes what Go encoded and, where the encoding is
// canonical, encodes the same message again and compares bytes. Nothing in this program
// shares code with the Rust crate, so an error in a field number or a type there cannot be
// matched by the same error here.
//
// Usage: go run ./cmd/golden > ../tests/golden/vectors.json
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocfilter "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	procv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

type vector struct {
	Name string `json:"name"`
	Hex  string `json:"hex"`
}

var marshal = proto.MarshalOptions{Deterministic: true}

func must(message proto.Message) string {
	bytes, err := marshal.Marshal(message)
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(bytes)
}

func header(key, value string) *corev3.HeaderValue {
	return &corev3.HeaderValue{Key: key, RawValue: []byte(value)}
}

func metadata(namespace, key, value string) *corev3.Metadata {
	return &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{
		namespace: {Fields: map[string]*structpb.Value{key: structpb.NewStringValue(value)}},
	}}
}

func main() {
	const claim = "0123456789abcdef0123456789abcdef"
	// A token as the server writes one for a refusal: "e1.", the expiry as sixteen hexadecimal
	// digits, ".", and a 32-byte tag as sixty-four.
	const echoToken = "e1.0000000000002af8.00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	// The ADR 0015 refusal body for dependency_unavailable at the admit stage: the closed reason,
	// the stage and the default retry delay, and nothing else.
	const refusal = `{"reason":"dependency_unavailable","stage":"admit","retry_after_secs":1}`
	vectors := []vector{}
	add := func(name string, message proto.Message) {
		vectors = append(vectors, vector{Name: name, Hex: must(message)})
	}

	// ---- ext_authz: what Envoy sends ----------------------------------------------------
	add("check_request", &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Source: &authv3.AttributeContext_Peer{
			Principal:   "spiffe://prod.tatarus.internal/ns/agents/sa/payments",
			Certificate: "-----BEGIN%20CERTIFICATE-----%0AMIIB%0A-----END%20CERTIFICATE-----%0A",
		},
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Id:       "6f0e0d0c-aaaa-bbbb-cccc-000000000001",
			Method:   "POST",
			Path:     "/mcp?session=1",
			Host:     "gateway.prod.example",
			Scheme:   "https",
			Protocol: "HTTP/2",
			Size:     46,
			Headers: map[string]string{
				"authorization": "Bearer aaa.bbb.ccc",
				"content-type":  "application/json",
				"x-request-id":  "6f0e0d0c-aaaa-bbbb-cccc-000000000001",
			},
		}},
		ContextExtensions: map[string]string{"tatarus.route": "payments-v1"},
	}})
	add("check_request_header_map", &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: "POST",
			Path:   "/mcp",
			HeaderMap: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
				header("authorization", "Bearer one"),
				header("authorization", "Bearer two"),
				header("x-forwarded-for", "10.0.0.1"),
			}},
		}},
	}})
	add("check_request_unknown_fields", &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Destination: &authv3.AttributeContext_Peer{Service: "backend"},
		TlsSession:  &authv3.AttributeContext_TLSSession{Sni: "gateway.prod.example"},
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: "GET",
			Path:   "/health",
			Query:  "a=b",
		}},
	}})

	// ---- ext_authz: what a server answers -----------------------------------------------
	add("check_response_ok", &authv3.CheckResponse{
		Status: &statuspb.Status{Code: 0},
		HttpResponse: &authv3.CheckResponse_OkResponse{OkResponse: &authv3.OkHttpResponse{
			HeadersToRemove: []string{"authorization", "x-tatarus-subject"},
		}},
		DynamicMetadata: &structpb.Struct{Fields: map[string]*structpb.Value{
			"tatarus.claim": structpb.NewStringValue(claim),
		}},
	})
	add("check_response_denied", &authv3.CheckResponse{
		// Envoy reads only whether the code is OK (0); 14 is UNAVAILABLE, for the access log.
		Status: &statuspb.Status{Code: 14},
		HttpResponse: &authv3.CheckResponse_DeniedResponse{DeniedResponse: &authv3.DeniedHttpResponse{
			Status: &typev3.HttpStatus{Code: typev3.StatusCode_ServiceUnavailable},
			Headers: []*corev3.HeaderValueOption{
				// ext_authz reads Value and ignores RawValue, so a denial carries text.
				{Header: &corev3.HeaderValue{Key: "content-type", Value: "application/json"}, AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD},
				{Header: &corev3.HeaderValue{Key: "retry-after", Value: "1"}, AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD},
			},
			Body: refusal,
		}},
	})

	// The same refusal with the token that lets it come back through ext_proc.
	add("check_response_denied_with_echo", &authv3.CheckResponse{
		Status: &statuspb.Status{Code: 14},
		HttpResponse: &authv3.CheckResponse_DeniedResponse{DeniedResponse: &authv3.DeniedHttpResponse{
			Status: &typev3.HttpStatus{Code: typev3.StatusCode_ServiceUnavailable},
			Headers: []*corev3.HeaderValueOption{
				{Header: &corev3.HeaderValue{Key: "content-type", Value: "application/json"}, AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD},
				{Header: &corev3.HeaderValue{Key: "retry-after", Value: "1"}, AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD},
			},
			Body: refusal,
		}},
		DynamicMetadata: &structpb.Struct{Fields: map[string]*structpb.Value{
			"tatarus.claim": structpb.NewStringValue(echoToken),
		}},
	})

	// ---- ext_proc: what Envoy sends -----------------------------------------------------
	first := &procv3.ProcessingRequest{
		Request: &procv3.ProcessingRequest_RequestHeaders{RequestHeaders: &procv3.HttpHeaders{
			Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{
				header(":method", "POST"),
				header(":path", "/mcp?session=1"),
				header(":authority", "gateway.prod.example"),
				header("content-type", "application/json"),
				header("x-request-id", "6f0e0d0c-aaaa-bbbb-cccc-000000000001"),
			}},
		}},
		MetadataContext: metadata("envoy.filters.http.ext_authz", "tatarus.claim", claim),
		ProtocolConfig: &procv3.ProtocolConfiguration{
			RequestBodyMode:  extprocfilter.ProcessingMode_BUFFERED,
			ResponseBodyMode: extprocfilter.ProcessingMode_BUFFERED,
		},
	}
	add("processing_request_headers_first", first)
	add("processing_request_headers_end_of_stream", &procv3.ProcessingRequest{
		Request: &procv3.ProcessingRequest_RequestHeaders{RequestHeaders: &procv3.HttpHeaders{
			Headers:     &corev3.HeaderMap{Headers: []*corev3.HeaderValue{header(":method", "GET")}},
			EndOfStream: true,
		}},
	})
	add("processing_request_body", &procv3.ProcessingRequest{
		Request: &procv3.ProcessingRequest_RequestBody{RequestBody: &procv3.HttpBody{
			Body:        []byte(`{"jsonrpc":"2.0","method":"tools/call","id":1}`),
			EndOfStream: true,
		}},
	})
	add("processing_request_response_headers", &procv3.ProcessingRequest{
		Request: &procv3.ProcessingRequest_ResponseHeaders{ResponseHeaders: &procv3.HttpHeaders{
			Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{header(":status", "200")}},
		}},
	})
	add("processing_request_response_body", &procv3.ProcessingRequest{
		Request: &procv3.ProcessingRequest_ResponseBody{ResponseBody: &procv3.HttpBody{
			Body:        []byte(`{"result":{}}`),
			EndOfStream: true,
		}},
	})
	add("processing_request_request_trailers", &procv3.ProcessingRequest{
		Request: &procv3.ProcessingRequest_RequestTrailers{RequestTrailers: &procv3.HttpTrailers{
			Trailers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{header("x-trailer", "1")}},
		}},
	})
	add("processing_request_observability", &procv3.ProcessingRequest{
		Request: &procv3.ProcessingRequest_RequestHeaders{RequestHeaders: &procv3.HttpHeaders{
			Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{header(":method", "POST")}},
		}},
		ObservabilityMode: true,
	})
	add("processing_request_unknown_fields", &procv3.ProcessingRequest{
		Request: &procv3.ProcessingRequest_RequestHeaders{RequestHeaders: &procv3.HttpHeaders{
			Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{header(":method", "POST")}},
		}},
		Attributes: map[string]*structpb.Struct{"request.path": {Fields: map[string]*structpb.Value{"x": structpb.NewStringValue("y")}}},
		FlowControlInit: &procv3.ProcessingRequest_FlowControlInit{
			InitialWindowDownstreamToSidestream: 1024,
		},
	})
	add("processing_request_other_body_modes", &procv3.ProcessingRequest{
		Request: &procv3.ProcessingRequest_RequestHeaders{RequestHeaders: &procv3.HttpHeaders{
			Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{header(":method", "POST")}},
		}},
		ProtocolConfig: &procv3.ProtocolConfiguration{
			RequestBodyMode:  extprocfilter.ProcessingMode_FULL_DUPLEX_STREAMED,
			ResponseBodyMode: extprocfilter.ProcessingMode_STREAMED,
		},
	})

	// ---- ext_proc: what a server answers ------------------------------------------------
	// Each vector is an answer the reference driver sends. The bodies and header values are the
	// ones the Rust tests build, written out here by hand.
	add("processing_response_continue_headers", &procv3.ProcessingResponse{
		Response: &procv3.ProcessingResponse_RequestHeaders{RequestHeaders: &procv3.HeadersResponse{
			Response: &procv3.CommonResponse{},
		}},
	})
	add("processing_response_continue_response_headers", &procv3.ProcessingResponse{
		Response: &procv3.ProcessingResponse_ResponseHeaders{ResponseHeaders: &procv3.HeadersResponse{
			Response: &procv3.CommonResponse{},
		}},
	})
	add("processing_response_continue_response_body", &procv3.ProcessingResponse{
		Response: &procv3.ProcessingResponse_ResponseBody{ResponseBody: &procv3.BodyResponse{
			Response: &procv3.CommonResponse{},
		}},
	})
	add("processing_response_release_body", &procv3.ProcessingResponse{
		Response: &procv3.ProcessingResponse_RequestBody{RequestBody: &procv3.BodyResponse{
			Response: &procv3.CommonResponse{
				HeaderMutation: &procv3.HeaderMutation{
					SetHeaders: []*corev3.HeaderValueOption{
						{Header: &corev3.HeaderValue{Key: "authorization", RawValue: []byte("Bearer minted.token.value")}, AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD},
						{Header: &corev3.HeaderValue{Key: "content-length", RawValue: []byte("46")}, AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD},
					},
					RemoveHeaders: []string{"x-tatarus-subject"},
				},
				BodyMutation: &procv3.BodyMutation{Mutation: &procv3.BodyMutation_Body{Body: []byte(`{"jsonrpc":"2.0","method":"tools/call","id":1}`)}},
			},
		}},
	})
	add("processing_response_release_headers", &procv3.ProcessingResponse{
		Response: &procv3.ProcessingResponse_RequestHeaders{RequestHeaders: &procv3.HeadersResponse{
			Response: &procv3.CommonResponse{
				HeaderMutation: &procv3.HeaderMutation{
					SetHeaders: []*corev3.HeaderValueOption{
						{Header: &corev3.HeaderValue{Key: "authorization", RawValue: []byte("Bearer minted.token.value")}, AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD},
					},
					RemoveHeaders: []string{"x-tatarus-subject"},
				},
			},
		}},
	})
	add("processing_response_deliver_body", &procv3.ProcessingResponse{
		Response: &procv3.ProcessingResponse_ResponseBody{ResponseBody: &procv3.BodyResponse{
			Response: &procv3.CommonResponse{
				HeaderMutation: &procv3.HeaderMutation{
					SetHeaders: []*corev3.HeaderValueOption{
						{Header: &corev3.HeaderValue{Key: "content-length", RawValue: []byte("13")}, AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD},
					},
					RemoveHeaders: []string{"transfer-encoding"},
				},
				BodyMutation: &procv3.BodyMutation{Mutation: &procv3.BodyMutation_Body{Body: []byte(`{"result":{}}`)}},
			},
		}},
	})
	add("processing_response_immediate", &procv3.ProcessingResponse{
		Response: &procv3.ProcessingResponse_ImmediateResponse{ImmediateResponse: &procv3.ImmediateResponse{
			Status: &typev3.HttpStatus{Code: typev3.StatusCode_ServiceUnavailable},
			Headers: &procv3.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{
				{Header: &corev3.HeaderValue{Key: "content-type", RawValue: []byte("application/json")}, AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD},
				{Header: &corev3.HeaderValue{Key: "retry-after", RawValue: []byte("1")}, AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD},
			}},
			Body:    []byte(refusal),
			Details: "dependency_unavailable",
		}},
	})

	sort.Slice(vectors, func(i, j int) bool { return vectors[i].Name < vectors[j].Name })
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(vectors); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
