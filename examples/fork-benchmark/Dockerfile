FROM docker.io/fortio/fortio@sha256:516a4d9369652532ce85c1a7bb7893478fb8deb8f984df01d0a7cd7bcc3afeec AS fortio
FROM docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
COPY --from=fortio /usr/bin/fortio /usr/bin/fortio
COPY --chmod=0555 stock fork runner /rig/
USER 65532:65532
ENTRYPOINT ["/rig/runner"]
