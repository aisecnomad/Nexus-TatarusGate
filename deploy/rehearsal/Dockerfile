FROM docker.io/library/python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
RUN mkdir -p /var/lib/rehearsal && chown 10001:10001 /var/lib/rehearsal
COPY --chmod=0555 tatarus-connector /usr/local/bin/tatarus-connector
COPY --chmod=0444 backend_probe.py /opt/backend_probe.py
USER 10001:10001
ENTRYPOINT ["python3", "-I", "-B", "/opt/backend_probe.py"]
