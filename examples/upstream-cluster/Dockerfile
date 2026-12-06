FROM scratch
COPY --chown=65532:65532 --chmod=0555 agentgateway /agentgateway
USER 65532:65532
ENTRYPOINT ["/agentgateway"]
