"""Policy and catalogue access. Both are re-read when the file changes, so no restart is ever needed."""

import os
import re
import threading
from pathlib import Path

import yaml
from sentinel_sandbox.catalog import load

LEVELS = ["ALLOW", "MONITOR", "STEP_UP", "BLOCK"]
CLASSES = ["Public", "Internal", "Confidential", "Restricted"]
OPS = {
    "eq": lambda a, b: str(a) == str(b),
    "ne": lambda a, b: str(a) != str(b),
    "gt": lambda a, b: float(a) > float(b),
    "ge": lambda a, b: float(a) >= float(b),
    "lt": lambda a, b: float(a) < float(b),
    "le": lambda a, b: float(a) <= float(b),
    "contains": lambda a, b: str(b).lower() in str(a).lower(),
}
DEFAULT_PATH = Path(__file__).resolve().parent.parent / "policy" / "policy.yaml"
RULE_FIELDS = {"id", "effect", "reason", "agents", "except_agents", "tools", "resources", "when"}


def validate(policy: dict) -> dict:
    """Raise ValueError if the policy is not usable. A typo must never silently weaken enforcement."""
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    for key in ("corporate_domain", "agents", "default_agent", "scoring", "provenance", "iam"):
        if key not in policy:
            raise ValueError(f"missing section '{key}'")
    for agent, tools in [*policy["agents"].items(), ("default_agent", policy["default_agent"])]:
        for tool, effect in tools.items():
            if effect not in LEVELS:
                raise ValueError(f"{agent}.{tool}: effect {effect!r} is not one of {LEVELS}")
    for rule in policy.get("rules") or []:
        if not {"id", "effect"} <= set(rule) or rule["effect"] not in LEVELS:
            raise ValueError(f"rule {rule.get('id', rule)} needs an id and a valid effect")
        if extra := set(rule) - RULE_FIELDS:
            raise ValueError(f"rule {rule['id']}: unknown field(s) {sorted(extra)}")
        for field in ("agents", "except_agents", "tools", "resources", "when"):
            if field in rule and not isinstance(rule[field], list):
                raise ValueError(f"rule {rule['id']}: '{field}' must be a list")
        for cond in rule.get("when", []):
            if set(cond) != {"arg", "op", "value"} or cond["op"] not in OPS:
                raise ValueError(f"rule {rule['id']}: bad condition {cond}")
    re.compile(policy["iam"]["block"])
    re.compile(policy["iam"]["low_risk"])
    return policy


class PolicyStore:
    def __init__(self, path: Path | None = None, on_reload=None) -> None:
        self.path = Path(path or os.environ.get("TRACEGATE_POLICY") or DEFAULT_PATH)
        self.on_reload = on_reload or (lambda ok, message: None)
        self._lock = threading.Lock()
        self._stamp = self._stat()
        self._policy = validate(yaml.safe_load(self.path.read_text()))

    def _stat(self):
        s = self.path.stat()
        return s.st_mtime_ns, s.st_size, s.st_ino

    def get(self) -> dict:
        try:
            stamp = self._stat()
        except OSError:  # an editor is replacing the file: keep the last good policy
            return self._policy
        if stamp == self._stamp:
            return self._policy
        with self._lock:
            if stamp != self._stamp:
                self._stamp = stamp
                try:
                    self._policy = validate(yaml.safe_load(self.path.read_text()))
                    self.on_reload(True, "policy reloaded")
                except Exception as e:  # noqa: BLE001  (any broken edit keeps the last good policy)
                    self.on_reload(False, f"policy edit rejected, previous policy still active: {e}")
        return self._policy


def classify(resource: str, policy: dict) -> tuple[str, str]:
    """(classification, owner) of a resource; documented defaults for resources created at runtime."""
    entry = load("resources")["resources"].get(resource)
    if entry:
        return entry["classification"], entry.get("owner", "")
    if resource.startswith("egress."):
        return "Public", ""
    for prefix, cls in policy["default_classification"].items():
        if resource.startswith(prefix):
            return cls, ""
    return "Confidential", ""


def rule_applies(rule: dict, agent: str, tool: str, resource: str, args: dict) -> bool:
    if "agents" in rule and agent not in rule["agents"]:
        return False
    if agent in rule.get("except_agents", []):
        return False
    if "tools" in rule and tool not in rule["tools"]:
        return False
    if "resources" in rule and resource not in rule["resources"]:
        return False
    for cond in rule.get("when", []):
        try:
            if not OPS[cond["op"]](args.get(cond["arg"]), cond["value"]):
                return False
        except (TypeError, ValueError):  # not comparable: a restriction applies, a grant does not
            return rule["effect"] != "ALLOW"
    return True
