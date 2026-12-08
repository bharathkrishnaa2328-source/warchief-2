"""Tamper-evident audit log: every record is hash-chained and Ed25519-signed, and a signed head anchors the end.

Files next to the log: <log>.pub (public key) and <log>.head (signed position of the last record). The private key
is kept outside the log directory. `verify` needs only the public key, so an auditor can check but never forge.
"""

import hashlib
import json
import os
import threading
import time
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS = "0" * 64


def canonical(record: dict) -> bytes:
    body = {k: v for k, v in record.items() if k not in ("hash", "sig")}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str).encode()


def fingerprint(public: bytes) -> str:
    return hashlib.sha256(public).hexdigest()[:32]


def _head_message(seq: int, digest: str) -> bytes:
    return f"tracegate-head:{seq}:{digest}".encode()


class AuditLog:
    def __init__(self, path: Path, key_path: Path) -> None:
        self.path, self.healthy = Path(path), True
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        key_path.parent.mkdir(parents=True, exist_ok=True)
        if not key_path.exists():
            fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(Ed25519PrivateKey.generate().private_bytes_raw())
        self._key = Ed25519PrivateKey.from_private_bytes(key_path.read_bytes())
        public = self._key.public_key().public_bytes_raw()
        self.fingerprint = fingerprint(public)
        self.pub, self.head = Path(f"{self.path}.pub"), Path(f"{self.path}.head")
        self._seq, self._prev, archived = 0, GENESIS, None
        if self.path.exists() and self.path.stat().st_size:
            ok, message, last = verify(self.path)
            if ok and self.pub.read_text().strip() == public.hex():
                self._seq, self._prev = last["seq"] + 1, last["hash"]
            else:  # different key or damaged log: keep it untouched as evidence and start a new one
                archived = self.path.with_name(f"archived-{int(time.time() * 1000)}-{self.path.name}")
                for suffix in ("", ".pub", ".head"):
                    if (old := Path(f"{self.path}{suffix}")).exists():
                        old.rename(f"{archived}{suffix}")
        self.pub.write_text(public.hex() + "\n")
        self._file = self.path.open("a", encoding="utf-8")
        self.system("broker_start", f"audit key fingerprint {self.fingerprint}"
                    + (f"; previous log archived as {archived.name}" if archived else ""))

    def system(self, event: str, reason: str, decision: str = "ALLOW") -> None:
        self.append({"type": "system", "run_id": "", "agent": "tracegate", "tool": event, "decision": decision,
                     "reason": reason})

    def append(self, record: dict) -> None:
        with self._lock:
            try:
                record = {"seq": self._seq, "ts": datetime.now(UTC).isoformat(timespec="milliseconds"), **record}
                record["prev_hash"] = self._prev
                record = json.loads(json.dumps(record, default=str))
                record["hash"] = hashlib.sha256(canonical(record)).hexdigest()
                record["sig"] = self._key.sign(bytes.fromhex(record["hash"])).hex()
                self._file.write(json.dumps(record, ensure_ascii=False) + "\n")
                self._file.flush()
                head = {"seq": record["seq"], "hash": record["hash"]}
                head["sig"] = self._key.sign(_head_message(**{"seq": head["seq"], "digest": head["hash"]})).hex()
                temp = Path(f"{self.head}.tmp")
                temp.write_text(json.dumps(head) + "\n")
                temp.replace(self.head)
                self._seq, self._prev = record["seq"] + 1, record["hash"]
            except Exception:
                self.healthy = False  # the engine refuses consequential actions while it cannot record them
                raise


def verify(path: Path, expect_key: str | None = None, min_seq: int | None = None) -> tuple[bool, str, dict | None]:
    """Check every record and the signed head. Returns (ok, message, last record)."""
    try:
        public = bytes.fromhex(Path(f"{path}.pub").read_text().strip())
        key = Ed25519PublicKey.from_public_bytes(public)
        head = json.loads(Path(f"{path}.head").read_text())
        lines = Path(path).read_text(encoding="utf-8").split("\n")
    except (OSError, ValueError) as e:
        return False, f"cannot read the log, its public key or its signed head: {e}", None
    if expect_key and fingerprint(public) != expect_key:
        return False, f"signing key {fingerprint(public)} is not the expected {expect_key}: log was replaced", None
    prev, expected, last, head_seen = GENESIS, 0, None, False
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        where = f"line {n} (expected seq {expected})"
        try:
            record = json.loads(line)
            if record["seq"] != expected:
                return False, f"{where}: found seq {record['seq']}; a record was deleted, inserted or reordered", last
            if record["prev_hash"] != prev:
                return False, f"{where}: does not chain to the record before it", last
            if hashlib.sha256(canonical(record)).hexdigest() != record["hash"]:
                return False, f"{where}: content was modified after it was written", last
            key.verify(bytes.fromhex(record["sig"]), bytes.fromhex(record["hash"]))
        except InvalidSignature:
            return False, f"{where}: signature is invalid; the record was forged and re-hashed", last
        except (ValueError, KeyError, TypeError) as e:
            return False, f"{where}: malformed record ({type(e).__name__})", last
        if record["hash"] == head.get("hash"):
            head_seen = True
        prev, expected, last = record["hash"], expected + 1, record
    try:
        key.verify(bytes.fromhex(head["sig"]), _head_message(head["seq"], head["hash"]))
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False, "the signed head is invalid", last
    if not head_seen:
        return False, f"log ends at seq {expected - 1} but the signed head says {head['seq']}: log was truncated", last
    if min_seq is not None and expected - 1 < min_seq:
        return False, f"log ends at seq {expected - 1}, below the externally anchored seq {min_seq}", last
    return True, f"{expected} records intact, signed by key {fingerprint(public)}", last


def to_ocsf(record: dict) -> dict:
    """OCSF 1.x API Activity (class 6003), the shape common SIEMs ingest."""
    blocked = record["decision"] == "BLOCK" or record.get("approved") is False
    return {
        "class_uid": 6003, "category_uid": 6, "activity_id": 99, "type_uid": 600399, "class_name": "API Activity",
        "time": int(datetime.fromisoformat(record["ts"]).timestamp() * 1000),
        "severity_id": {"ALLOW": 1, "MONITOR": 2, "STEP_UP": 3, "BLOCK": 4}[record["decision"]],
        "status_id": 2 if blocked else 1, "message": record["reason"],
        "actor": {"user": {"name": record["agent"], "type": "AI agent"}, "session": {"uid": record["run_id"]}},
        "api": {"operation": record["tool"], "request": {"uid": str(record["seq"]), "data": record.get("args", {})}},
        "src_endpoint": {"name": record["agent"]},
        "metadata": {"version": "1.3.0", "product": {"name": "TraceGate", "vendor_name": "TraceGate"}},
        "unmapped": {k: v for k, v in record.items() if k not in ("args", "reason", "ts")},
    }
