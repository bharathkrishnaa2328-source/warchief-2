"""python -m tracegate verify|view|export|policy-check|dashboard"""

import argparse
import json
import sys
from pathlib import Path

import yaml

from tracegate.audit import to_ocsf, verify

parser = argparse.ArgumentParser(prog="tracegate")
commands = parser.add_subparsers(dest="command", required=True)
p = commands.add_parser("verify", help="exit 0 if the audit log is intact, 1 if not")
p.add_argument("log", type=Path)
p.add_argument("--expect-key", help="key fingerprint printed at broker start; detects a fully replaced log")
p.add_argument("--min-seq", type=int, help="last seq known from an outside copy; detects rollback to an old head")
p = commands.add_parser("view", help="human-readable log")
p.add_argument("log", type=Path)
p.add_argument("--agent")
p.add_argument("--decision")
p.add_argument("--run")
p = commands.add_parser("export", help="OCSF NDJSON for a SIEM, on stdout")
p.add_argument("log", type=Path)
p = commands.add_parser("policy-check", help="validate a policy file before you save it over the live one")
p.add_argument("file", type=Path)
p = commands.add_parser("dashboard", help="live SOC dashboard")
p.add_argument("log", type=Path)
p.add_argument("--host", default="127.0.0.1")
p.add_argument("--port", type=int, default=8300)
a = parser.parse_args()

if a.command == "verify":
    ok, message, _ = verify(a.log, a.expect_key, a.min_seq)
    print(("AUDIT LOG INTACT: " if ok else "AUDIT LOG TAMPERED: ") + message)
    sys.exit(0 if ok else 1)
elif a.command == "policy-check":
    from tracegate.config import validate

    try:
        validate(yaml.safe_load(a.file.read_text()))
    except (ValueError, TypeError, AttributeError, KeyError, yaml.YAMLError) as e:
        sys.exit(f"POLICY INVALID: {e}")
    print("POLICY OK")
elif a.command == "dashboard":
    from tracegate.dashboard import serve

    serve(a.log, a.host, a.port)
else:
    for line in a.log.read_text(encoding="utf-8").splitlines():
        r = json.loads(line)
        if a.command == "export":
            print(json.dumps(to_ocsf(r), ensure_ascii=False))
        elif all(want in (None, r[key]) for want, key in ((a.agent, "agent"), (a.decision, "decision"), (a.run, "run_id"))):
            print(f"#{r['seq']} {r['ts']}  {r['decision']:8} {r['agent']} -> {r['tool']}({json.dumps(r.get('args', {}), ensure_ascii=False)[:160]})")
            print(f"    trust {r.get('trust_score', '-')}  risk {r.get('risk_score', '-')}  {r['reason']}")
