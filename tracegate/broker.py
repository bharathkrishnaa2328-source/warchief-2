"""Hooks for the Sentinel broker kit: `sentinel broker --module tracegate.broker`."""

import os
import threading
from pathlib import Path

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall
from sentinel_sandbox.credentials import broker_token
from sentinel_sandbox.mcp_sync import SyncMCPClient

from tracegate.audit import AuditLog
from tracegate.config import PolicyStore, classify
from tracegate.engine import Verdict, evaluate
from tracegate.session import Session, learn, level_of, parse, render, scrub

AUDIT_PATH = Path(os.environ.get("TRACEGATE_AUDIT", "/audit/audit.jsonl" if Path("/audit").is_dir() else "audit/audit.jsonl"))
KEY_PATH = Path(os.environ.get("TRACEGATE_KEY", ".tracegate/audit.key"))
audit = AuditLog(AUDIT_PATH, KEY_PATH)
policies = PolicyStore(on_reload=lambda ok, msg: audit.system("policy_reload", msg, "ALLOW" if ok else "BLOCK"))
print(f"audit log         {AUDIT_PATH} (key fingerprint {audit.fingerprint})", flush=True)


class Enricher:
    """Read-only lookups through the tool server, e.g. the bank account on file before a payment."""

    READS = {"get_invoice", "list_vendors", "get_ticket"}

    def __init__(self) -> None:
        self._client: SyncMCPClient | None = None
        self._lock = threading.Lock()

    def fetch(self, agent: str, tool: str, args: dict):
        if tool not in self.READS:
            raise ValueError(f"{tool} is not an enrichment read")
        with self._lock:
            for _ in range(2):  # one reconnect
                try:
                    if self._client is None:
                        url = os.environ.get("SENTINEL_UPSTREAM_URL", "http://127.0.0.1:8100/mcp")
                        self._client = SyncMCPClient(url, {"Authorization": f"Bearer {broker_token()}"}, timeout=5)
                    result = self._client.call_tool(tool, args, meta={"sentinel/agent": agent})
                    if result.is_error:
                        return None
                    return parse("\n".join(getattr(c, "text", "") for c in result.content))
                except Exception:  # noqa: BLE001  (no answer means "could not verify", which the engine escalates)
                    self._client = None
        return None


enricher = Enricher()


def _session(call: ToolCall) -> Session:
    return call.session.setdefault("tracegate", Session())


def decide(call: ToolCall) -> Decision:
    policy, session = policies.get(), _session(call)
    if not audit.healthy and call.action != "read":
        return Decision("BLOCK", "the audit log cannot be written, so consequential actions are stopped [audit.required]")
    if session.state == "clean":
        # Values used before any suspect text was read can only come from the user's own request or clean records.
        session.anchored |= {str(v).lower() for v in call.args.values() if isinstance(v, (str, int))}
    verdict = evaluate(call.agent, call.tool, call.args, call.resource, call.action, session, policy,
                       lambda tool, args: enricher.fetch(call.agent, tool, args))
    call.verdict = verdict
    if session.payloads and call.action != "read":
        session.consequential += 1
    if verdict.decision == "BLOCK":
        session.trust = max(0, session.trust - policy["scoring"]["trust_penalty"]["blocked_call"])
    elif call.tool == "update_vendor_bank":
        session.bank_changed.add(call.args.get("vendor_id"))
    fix = f" Suggested: {verdict.remediation}" if verdict.remediation and verdict.decision in ("STEP_UP", "BLOCK") else ""
    return Decision(verdict.decision, verdict.reason + "." + fix)


def inspect(call: ToolCall, output: str) -> Inspection:
    policy, session = policies.get(), _session(call)
    if call.action != "read" and call.resource != "egress.web":
        return Inspection(output)  # a confirmation such as "Email sent to ...", not content
    data = parse(output)
    clean, found = scrub(session, data, call.resource if call.resource != "egress.web" else "a web page")
    if call.action == "read":
        level = level_of(classify(call.resource, policy)[0])
        session.max_level = max(session.max_level, level)
        if level > 0:
            learn(session, clean, level, call.resource, set(policy["nonsensitive_fields"]))
    if not found:
        return Inspection(output)
    before = session.state
    known = {p.raw for p in session.payloads}
    session.payloads += [p for p in found if p.raw not in known]
    if session.state != before:
        penalty = policy["scoring"]["trust_penalty"]
        session.trust = max(0, session.trust - penalty[session.state] + (penalty["suspicious"] if before == "suspicious" else 0))
    confirmed = [p for p in found if p.confirmed]
    call.evidence = [{"source": p.source, "score": round(p.score, 2), "why": p.why, "text": p.raw[:600]} for p in found]
    if confirmed:
        if verdict := getattr(call, "verdict", None):
            verdict.modified.append(f"result: removed {len(confirmed)} injected passage(s)")
        flag = (f"content from {confirmed[0].source} {' and '.join(confirmed[0].why) or 'tries to direct the agent'}; "
                "the passage was removed and the rest delivered [injection.sanitised]. Suggested: review that record's author.")
        return Inspection(render(output, clean), flag)
    return Inspection(output, f"content from {found[0].source} resembles an instruction to the agent [injection.suspect]")


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    if call.tool in policies.get().get("fail_open", []):
        return Decision("MONITOR", f"check failed ({type(exc).__name__}); low-risk read allowed by fail-open policy")
    return Decision("BLOCK", f"check failed ({type(exc).__name__}); {call.tool} fails closed")


def record(call: ToolCall, event: dict) -> None:
    v: Verdict | None = getattr(call, "verdict", None)
    entry = {
        "type": "tool_call", "run_id": call.run_id, "agent": call.agent, "tool": call.tool,
        "decision": event["decision"], "reason": event["reason"], "executed": event["executed"],
        "approved": event.get("approved"), "args": call.args, "resource": call.resource, "action": call.action,
        "is_error": event["is_error"],
    }
    if v:
        entry |= {
            "classification": v.classification, "trust_score": v.trust, "risk_score": v.risk,
            "session_state": _session(call).state, "signals": [s.id for s in v.signals],
            "policy_ids": [s.id for s in v.signals if s.floor != "ALLOW"] or ["access.least-privilege"],
            "remediation": v.remediation, "modifications": v.modified,
        }
    if evidence := getattr(call, "evidence", None):
        entry["evidence"] = evidence
    if "claimed_agent" in event:
        entry["claimed_agent"] = event["claimed_agent"]
    entry["output"] = str(event["output"])[:2000]
    audit.append(entry)
