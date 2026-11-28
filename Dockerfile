# syntax=docker/dockerfile:1
# Pin both base images by a digest you have verified:
#   docker buildx imagetools inspect node:22-slim
#   docker buildx imagetools inspect python:3.14-slim
ARG NODE_IMAGE=node:22-slim@sha256:REPLACE_WITH_VERIFIED_DIGEST
ARG PYTHON_IMAGE=python:3.14-slim@sha256:REPLACE_WITH_VERIFIED_DIGEST

FROM ${NODE_IMAGE} AS node

FROM ${PYTHON_IMAGE}
ARG CLAUDE_CODE_VERSION
RUN test -n "$CLAUDE_CODE_VERSION" \
      || { echo "Set --build-arg CLAUDE_CODE_VERSION=<exact version>" >&2; exit 1; }

# Node for Claude Code and npm lockfile regeneration
COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -s ../lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
 && apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git openssl \
 && rm -rf /var/lib/apt/lists/* \
 && npm install -g "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
 && npm cache clean --force \
 && useradd --create-home --uid 10001 remediator

# Root-owned and read-only, so the user Claude runs as cannot change its own
# rules. --chmod matters: a checkout on Windows or a permissive umask would
# otherwise copy the files in world-writable.
COPY --chmod=0644 managed-settings.json /etc/claude-code/managed-settings.json
COPY --chmod=0755 skills/ /home/remediator/.claude/skills/
COPY --chmod=0644 *.py remediation.schema.json /app/
COPY --chmod=0755 templates/ /app/templates/
RUN chmod 0755 /app /etc/claude-code \
 && chown remediator:remediator /home/remediator/.claude \
 && mkdir /work && chown remediator:remediator /work

USER remediator
ENV PYTHONUNBUFFERED=1
# -s -E: ignore user site-packages and PYTHON* variables; -B: no .pyc files
ENTRYPOINT ["python3.14", "-s", "-E", "-B", "/app/run.py"]
