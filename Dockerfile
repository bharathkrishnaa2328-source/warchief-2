# docker build -t tracegate .
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
COPY vendor/sentinel-sandbox ./vendor/sentinel-sandbox
RUN uv sync --project vendor/sentinel-sandbox --frozen --no-dev
COPY tracegate ./tracegate
COPY policy ./policy
RUN mkdir -p /audit
ENV PATH=/app/vendor/sentinel-sandbox/.venv/bin:$PATH \
    SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve
# The audit log is written to /audit/audit.jsonl. The signing key stays in /app/.tracegate, outside that volume.
VOLUME /audit
EXPOSE 8200
CMD ["sentinel", "broker", "--module", "tracegate.broker"]
