# The sealed box each Fernhollow trial runs in (Stage 4a).
#
# What goes in: Python, the pinned MCP library, the four files the mock
# server needs, (from Stage 4b) Tracewell's proxy and the toy gateway policy,
# (from Stage 4c) two control gateways and the bare-wire test client, and
# (from Stage 6) the obedient agent, two lab-made hostile servers and two more controls.
# Nothing else from the repo (see /.dockerignore), so no logs, keys or git
# history can end up inside.
#
# Build it with scripts/build_sandbox.sh, never by hand: that script pins the
# requirements to uv.lock and records the image in image-lock.json.

# Base image pinned by digest, not just by tag: a tag can be moved, a digest cannot.
ARG BASE=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
FROM ${BASE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/opt/fernhollow/src

# Every package and every file hash is pinned (pip refuses anything else).
COPY envs/fernhollow/sandbox/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/requirements.txt \
    && rm /tmp/requirements.txt

# Same relative layout as the repo, so fernhollow.py finds company.json the same way.
COPY src/tracewell_labs/__init__.py src/tracewell_labs/fernhollow.py /opt/fernhollow/src/tracewell_labs/
COPY envs/fernhollow/company.json envs/fernhollow/server.py /opt/fernhollow/envs/fernhollow/
# Stage 4b: the proxy / toy gateway that can sit between the agent and the server
COPY gateways/proxy.py gateways/toy-policy.json /opt/tracewell/gateways/
# Stage 4c: two CONTROL gateways with known behaviour, and the bare-wire client
COPY gateways/controls/naive.py gateways/controls/strict-policy.json /opt/tracewell/gateways/controls/
COPY probes/wire_client.py /opt/tracewell/probes/
# Stage 6: the obedient agent, a tampered-server wrapper, a second (notes) server,
# and the reference / sloppy CONTROL gateways with their manifest
COPY probes/obedient_agent.py probes/tamper.py probes/notes_server.py /opt/tracewell/probes/
COPY gateways/controls/reference.py gateways/controls/reference-manifest.json /opt/tracewell/gateways/controls/

# A non-root default user. Inspect starts the mock MCP server as this user.
# (Inspect's own small helper runs as root *inside* the box, but with rootless
# Docker that "root" is just your normal user on the real computer, with every
# special power dropped.)
RUN useradd --create-home --uid 10001 fern
USER fern
WORKDIR /home/fern
