# The box agentgateway runs in for Tracewell's vendor runs (VENDOR_TESTING.md rule 5).
#
# It is the lab's sealed sandbox image (Python, the pinned MCP library, the
# mock Fernhollow server and the Stage 6 hostile servers) plus three things:
# the agentgateway release binary (checked against its published SHA-256),
# Tracewell's stdio bridge, its wall probe and the config templates. Nothing else.
#
# Build it only with scripts/build_agw_box.sh, which checks the base tag is the
# locked sandbox image ID and records the result in agw-image-lock.json.
# Every trial runs it under gVisor (runsc) with no network: see boxed.sh.
ARG SANDBOX_IMAGE=tracewell/fernhollow-sandbox:6
FROM ${SANDBOX_IMAGE}
ARG AGW_SHA256
USER root
COPY agentgateway-linux-amd64 /opt/agentgateway/agentgateway
RUN echo "${AGW_SHA256}  /opt/agentgateway/agentgateway" | sha256sum -c - \
    && chmod 0555 /opt/agentgateway/agentgateway
COPY agw_bridge.py walls.py /opt/agentgateway/
COPY configs/ /opt/agentgateway/configs/
USER fern
