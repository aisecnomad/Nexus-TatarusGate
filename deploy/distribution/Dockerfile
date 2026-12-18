FROM docker.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
ARG SOURCE_COMMIT
ARG VERSION
LABEL org.opencontainers.image.source="https://github.com/aisecnomad/Nexus-TatarusGate" \
      org.opencontainers.image.revision="$SOURCE_COMMIT" \
      org.opencontainers.image.version="$VERSION" \
      org.opencontainers.image.licenses="MIT"

# build-image.sh stages the release payload with explicit modes and timestamps.
COPY rootfs/ /
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/tatarusctl"]
CMD ["--help"]
