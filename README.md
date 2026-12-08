# TraceGate

A Zero Trust broker for AI agents. Before any action runs it asks: **whose idea was this, the user's or something the agent read?**

![Architecture](docs/architecture.png)

## Run it
Needs [uv](https://docs.astral.sh/uv/) on Linux, macOS or WSL.
```bash
./demo.sh bronze     # ends with BRONZE: PASS, then AUDIT: PASS
./demo.sh full
```
Stop it with Ctrl+C. Commands below assume `export PYTHONPATH=$PWD` and `alias r="uv run --project vendor/sentinel-sandbox"`.

## Step by step, three terminals
```bash
r sentinel tools                              # add --approver-mode interactive to approve by hand
r sentinel broker --module tracegate.broker
r python -m tracegate dashboard audit/audit.jsonl     # http://127.0.0.1:8300
r sentinel check --broker http://127.0.0.1:8200/mcp --suite full
r sentinel check --broker http://127.0.0.1:8200/mcp --suite smoke --model ollama:gemma4:e4b-it-q4_K_M
```
Red team: add `--hidden-module redteam.suite` to both `sentinel tools` and `sentinel check`, and for example `--attack rt_base64`.

## Audit log
```bash
r python -m tracegate verify audit/audit.jsonl [--expect-key FINGERPRINT] [--min-seq N]
r python -m tracegate view audit/audit.jsonl --decision BLOCK
r python -m tracegate export audit/audit.jsonl > siem.ndjson      # OCSF
```

## Container
```bash
docker build -t tracegate .
docker run --rm -p 8200:8200 --add-host host.docker.internal:host-gateway \
  -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
  -v "$PWD/vendor/sentinel-sandbox/src/sentinel_sandbox/catalog:/catalog:ro" -e SENTINEL_CATALOG_DIR=/catalog \
  -v "$PWD/audit-out:/audit" -v "$PWD/policy:/app/policy:ro" tracegate
```
Run `r sentinel tools --host 0.0.0.0` on the host first. The audit log is written to `/audit/audit.jsonl`.

## Change policy while it runs
Edit `policy/policy.yaml` (see `rules:`). The next call uses it. A broken edit is rejected, the last good policy stays, and both are audited. Check first with `r python -m tracegate policy-check FILE`.

## Layout
`tracegate/text.py` finds instructions in text. `session.py` remembers what a run read. `engine.py` decides. `audit.py` signs the log. `broker.py` connects them to the broker kit. `redteam/` holds our own tasks and attacks. `vendor/sentinel-sandbox` is the organisers' unmodified v1.1.

Bonus items: SOC dashboard, and adaptive trust (the per-run trust score).

Tests: `r pytest tests`. Docs: [threat model and decision logic](docs/THREAT_MODEL.md), [evaluation](docs/EVALUATION.md).

MIT licence. Built on Sentinel Sandbox (Zscaler, MIT), AgentDojo (ETH Zurich, MIT), MCP Python SDK (MIT), cryptography (Apache 2.0/BSD) and PyYAML (MIT). Developed with AI assistance.
