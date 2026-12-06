FROM scratch
COPY --chown=65532:65532 --chmod=0555 service /service
USER 65532:65532
ENTRYPOINT ["/service"]
