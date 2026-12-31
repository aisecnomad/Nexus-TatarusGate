FROM docker.io/fortio/fortio@sha256:516a4d9369652532ce85c1a7bb7893478fb8deb8f984df01d0a7cd7bcc3afeec AS fortio
FROM docker.io/library/debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
COPY --from=fortio /usr/bin/fortio /usr/bin/fortio
COPY --chmod=0555 stock fork runner /rig/
USER 65532:65532
ENTRYPOINT ["/rig/runner"]
