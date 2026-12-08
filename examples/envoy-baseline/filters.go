package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	procv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	fixturePath = "/fixture"
	inbound     = "Bearer fixture-caller"
	namespace   = "envoy.filters.http.ext_authz"
)

var fixtureBody = bytes.Repeat([]byte("r"), 2048)

type authorizer struct {
	authv3.UnimplementedAuthorizationServer
	clientHash [32]byte
	admitted   atomic.Uint32
}

func (a *authorizer) Check(_ context.Context, request *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	attrs := request.GetAttributes()
	httpRequest := attrs.GetRequest().GetHttp()
	encoded, err := url.PathUnescape(attrs.GetSource().GetCertificate())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid peer certificate")
	}
	block, _ := pem.Decode([]byte(encoded))
	if httpRequest.GetMethod() != http.MethodPost ||
		httpRequest.GetPath() != fixturePath ||
		httpRequest.GetHeaders()["authorization"] != inbound ||
		block == nil || block.Type != "CERTIFICATE" || sha256.Sum256(block.Bytes) != a.clientHash {
		return &authv3.CheckResponse{
			Status: &statuspb.Status{Code: int32(codes.PermissionDenied)},
			HttpResponse: &authv3.CheckResponse_DeniedResponse{
				DeniedResponse: &authv3.DeniedHttpResponse{
					Status: &typev3.HttpStatus{Code: typev3.StatusCode_Forbidden},
				},
			},
		}, nil
	}

	a.admitted.Add(1)
	return &authv3.CheckResponse{
		Status:       &statuspb.Status{Code: int32(codes.OK)},
		HttpResponse: &authv3.CheckResponse_OkResponse{OkResponse: &authv3.OkHttpResponse{}},
		DynamicMetadata: &structpb.Struct{Fields: map[string]*structpb.Value{
			"admitted": structpb.NewBoolValue(true),
		}},
	}, nil
}

type processor struct {
	procv3.UnimplementedExternalProcessorServer
	credential   string
	exchanged    atomic.Uint32
	exchangeDown atomic.Bool
}

func (p *processor) Process(stream procv3.ExternalProcessor_ProcessServer) error {
	headers, err := stream.Recv()
	if err != nil {
		return err
	}
	decision := headers.GetMetadataContext().GetFilterMetadata()[namespace]
	if headers.GetRequestHeaders() == nil || !decision.GetFields()["admitted"].GetBoolValue() {
		return status.Error(codes.PermissionDenied, "missing authorization decision")
	}
	for _, header := range headers.GetRequestHeaders().GetHeaders().GetHeaders() {
		if strings.EqualFold(header.GetKey(), "authorization") {
			return status.Error(codes.PermissionDenied, "inbound credential reached processing")
		}
	}
	if err := stream.Send(&procv3.ProcessingResponse{
		Response: &procv3.ProcessingResponse_RequestHeaders{
			RequestHeaders: &procv3.HeadersResponse{Response: &procv3.CommonResponse{}},
		},
	}); err != nil {
		return err
	}
	chunk, err := stream.Recv()
	if err != nil {
		return err
	}
	body := chunk.GetRequestBody()
	if body == nil || !body.GetEndOfStream() || !bytes.Equal(body.GetBody(), fixtureBody) {
		return status.Error(codes.PermissionDenied, "request body failed the buffered check")
	}
	if p.exchangeDown.Load() {
		return stream.Send(&procv3.ProcessingResponse{
			Response: &procv3.ProcessingResponse_ImmediateResponse{
				ImmediateResponse: &procv3.ImmediateResponse{
					Status:  &typev3.HttpStatus{Code: typev3.StatusCode_ServiceUnavailable},
					Details: "dependency_unavailable",
					Headers: &procv3.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{{
						Header: &corev3.HeaderValue{Key: "retry-after", RawValue: []byte("1")},
					}}},
				},
			},
		})
	}
	p.exchanged.Add(1)
	if err := stream.Send(&procv3.ProcessingResponse{
		Response: &procv3.ProcessingResponse_RequestBody{
			RequestBody: &procv3.BodyResponse{Response: &procv3.CommonResponse{
				Status: procv3.CommonResponse_CONTINUE_AND_REPLACE,
				HeaderMutation: &procv3.HeaderMutation{
					SetHeaders: []*corev3.HeaderValueOption{{
						Header:       &corev3.HeaderValue{Key: "authorization", RawValue: []byte(p.credential)},
						AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
					}},
				},
				BodyMutation: &procv3.BodyMutation{
					Mutation: &procv3.BodyMutation_Body{Body: fixtureBody},
				},
			}},
		},
	}); err != nil {
		return err
	}
	for {
		respMsg, err := stream.Recv()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch respMsg.GetRequest().(type) {
		case *procv3.ProcessingRequest_ResponseHeaders:
			if err := stream.Send(&procv3.ProcessingResponse{
				Response: &procv3.ProcessingResponse_ResponseHeaders{
					ResponseHeaders: &procv3.HeadersResponse{Response: &procv3.CommonResponse{}},
				},
			}); err != nil {
				return err
			}
		case *procv3.ProcessingRequest_ResponseBody:
			if err := stream.Send(&procv3.ProcessingResponse{
				Response: &procv3.ProcessingResponse_ResponseBody{
					ResponseBody: &procv3.BodyResponse{Response: &procv3.CommonResponse{}},
				},
			}); err != nil {
				return err
			}
		}
	}
}

type backend struct {
	credential string
	requests   atomic.Uint32
}

func (b *backend) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	b.requests.Add(1)
	body, err := io.ReadAll(io.LimitReader(request.Body, int64(len(fixtureBody)+1)))
	if err != nil || request.Method != http.MethodPost || request.URL.Path != fixturePath ||
		!bytes.Equal(body, fixtureBody) || request.Header.Get("Authorization") != b.credential ||
		len(request.Header.Values("Authorization")) != 1 {
		http.Error(response, "fixture verification failed", http.StatusInternalServerError)
		return
	}
	response.WriteHeader(http.StatusNoContent)
}
