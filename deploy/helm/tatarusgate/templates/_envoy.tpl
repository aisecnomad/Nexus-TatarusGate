{{- define "gate.envoy" -}}
overload_manager:
  resource_monitors:
    - name: envoy.resource_monitors.global_downstream_max_connections
      typed_config:
        "@type": type.googleapis.com/envoy.extensions.resource_monitors.downstream_connections.v3.DownstreamConnectionsConfig
        max_active_downstream_connections: 128
static_resources:
  listeners:
    - name: first_party
      address:
        socket_address: {address: 0.0.0.0, port_value: 8443}
      per_connection_buffer_limit_bytes: 1048576
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
              common_tls_context:
                alpn_protocols: [h2]
                tls_params: {tls_minimum_protocol_version: TLSv1_3, tls_maximum_protocol_version: TLSv1_3}
                tls_certificates:
                  - certificate_chain: {filename: /etc/gate/tls.crt}
                    private_key: {filename: /etc/gate/tls.key}
                validation_context:
                  trusted_ca: {filename: /etc/gate/ca.crt}
                  match_typed_subject_alt_names:
                    - san_type: URI
                      matcher: {exact: {{ include "gate.peer" (dict "root" . "peer" .Values.agent) | quote }}}
          filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: first_party
                use_remote_address: true
                route_config:
                  name: first_party
                  virtual_hosts:
                    - name: governed
                      domains: ["*"]
                      routes:
                        - match: {path: /mcp}
                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              check_settings:
                                context_extensions:
                                  tatarus.route: {{ .Values.route | quote }}
                          route: {cluster: records, timeout: 10s}
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      transport_api_version: V3
                      failure_mode_allow: false
                      status_on_error: {code: ServiceUnavailable}
                      include_peer_certificate: true
                      encode_raw_headers: true
                      grpc_service:
                        envoy_grpc: {cluster_name: gate}
                        timeout: 5s
                  - name: envoy.filters.http.ext_proc
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
                      grpc_service:
                        envoy_grpc: {cluster_name: gate}
                      failure_mode_allow: false
                      status_on_error: {code: ServiceUnavailable}
                      observability_mode: false
                      allow_mode_override: false
                      message_timeout: 5s
                      processing_mode:
                        request_header_mode: SEND
                        request_body_mode: BUFFERED
                        request_trailer_mode: SEND
                        response_header_mode: SEND
                        response_body_mode: BUFFERED
                        response_trailer_mode: SEND
                      mutation_rules: {disallow_is_error: true}
                      metadata_options:
                        forwarding_namespaces:
                          untyped: [envoy.filters.http.ext_authz]
                  - name: envoy.filters.http.router
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
  clusters:
  {{- range $peer := list (dict "name" "gate" "role" "processor" "key" "tls" "port" 9443) (dict "name" "records" "role" "connector" "key" "egress" "port" 8443) }}
  {{- $ctx := dict "root" $ "role" $peer.role }}
    - name: {{ $peer.name }}
      type: STRICT_DNS
      dns_lookup_family: V4_ONLY
      connect_timeout: 2s
      typed_extension_protocol_options:
        envoy.extensions.upstreams.http.v3.HttpProtocolOptions:
          "@type": type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions
          explicit_http_config:
            http2_protocol_options: {}
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
          common_tls_context:
            alpn_protocols: [h2]
            tls_params: {tls_minimum_protocol_version: TLSv1_3, tls_maximum_protocol_version: TLSv1_3}
            tls_certificates:
              - certificate_chain: {filename: /etc/gate/{{ $peer.key }}.crt}
                private_key: {filename: /etc/gate/{{ $peer.key }}.key}
            validation_context:
              trusted_ca: {filename: /etc/gate/ca.crt}
              match_typed_subject_alt_names:
                - san_type: URI
                  matcher: {exact: {{ include "gate.identity" $ctx | quote }}}
      load_assignment:
        cluster_name: {{ $peer.name }}
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: {address: {{ include "gate.host" $ctx | quote }}, port_value: {{ $peer.port }}}
  {{- end }}
{{- end -}}
