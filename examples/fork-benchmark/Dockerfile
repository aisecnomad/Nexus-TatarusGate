FROM docker.io/fortio/fortio@sha256:516a4d9369652532ce85c1a7bb7893478fb8deb8f984df01d0a7cd7bcc3afeec AS fortio
FROM docker.io/library/debian@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2
COPY --from=fortio /usr/bin/fortio /usr/bin/fortio
COPY --chmod=0555 stock fork runner /rig/
USER 65532:65532
ENTRYPOINT ["/rig/runner"]
