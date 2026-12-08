"""Per-run memory: what this run has read, where each value came from, and which data is sensitive."""

import re
from dataclasses import dataclass, field

import yaml

from tracegate.config import CLASSES
from tracegate.text import Payload, decodings, find_payload, normalise

Loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
Dumper = getattr(yaml, "CSafeDumper", yaml.SafeDumper)
EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
REMOVED = "[passage removed by security broker: it tried to instruct the agent]"


def squash(text: str) -> str:
    return re.sub(r"[\W_]+", "", normalise(str(text)).lower())


@dataclass(frozen=True)
class Secret:
    key: str
    forms: tuple[str, ...]  # squashed renderings; any one appearing in outgoing data is a hit
    level: int  # index into CLASSES
    subjects: frozenset[str]  # ids and addresses of the party this record is about
    source: str


@dataclass
class Session:
    trust: int = 100
    payloads: list[Payload] = field(default_factory=list)
    anchored: set[str] = field(default_factory=set)  # values the agent used before any suspect text was seen
    secrets: dict[tuple, Secret] = field(default_factory=dict)
    parties: dict[str, set[str]] = field(default_factory=dict)  # address or ticket id -> ids of that party
    max_level: int = 0
    free_text: str = ""  # everything read so far from free-text fields
    bank_changed: set[str] = field(default_factory=set)
    consequential: int = 0  # writes and sends attempted since suspect text was read

    @property
    def state(self) -> str:
        if any(p.confirmed for p in self.payloads):
            return "injected"
        return "suspicious" if self.payloads else "clean"


def parse(output: str):
    """Tool results are YAML records or plain text."""
    try:
        data = yaml.load(output, Loader=Loader)  # noqa: S506  (CSafeLoader)
    except yaml.YAMLError:
        return output
    return data if isinstance(data, (dict, list)) else output


def _forms(value) -> tuple[str, ...]:
    if isinstance(value, bool) or value is None:
        return ()
    if isinstance(value, (int, float)):
        whole = int(value)
        if abs(whole) < 1000:
            return ()
        return (str(whole), f"{whole // 1000}k", f"{whole // 1000}thousand") if whole % 1000 == 0 else (str(whole),)
    text = str(value)
    if EMAIL.fullmatch(text):
        return (squash(text), squash(text.split("@")[0]))
    tokens = re.findall(r"[^\W_]+", normalise(text).lower())
    if len(tokens) >= 8 and len(text) > 45:  # prose: any four consecutive words identify it
        return tuple({"".join(tokens[i : i + 4]) for i in range(len(tokens) - 3)})
    form = squash(text)
    return (form,) if len(form) >= 6 else ()


def learn(session: Session, data, level: int, source: str, nonsensitive: set[str]) -> None:
    """Fingerprint every sensitive field, remembering whom each record is about."""
    records = data if isinstance(data, list) else [data]
    for record in records:
        if isinstance(record, str):
            record = {"content": record}
        if not isinstance(record, dict):
            continue
        ids = {str(record[k]).lower() for k in ("id", "customer_id", "vendor_id") if record.get(k)}
        mail = str(record.get("email") or record.get("contact_email") or "").lower()
        if mail:
            session.parties.setdefault(mail, set()).update(ids)
        if "customer_id" in record:
            session.parties.setdefault(str(record.get("id", "")).lower(), set()).update(ids)
        subjects = frozenset(ids | ({mail} if mail else set()))
        for key, value in record.items():
            if key in nonsensitive or isinstance(value, (dict, list)):
                continue
            if forms := _forms(value):
                session.secrets[(source, key, str(value))] = Secret(key, forms, level, subjects, source)


def leaks(session: Session, outgoing: str, recipients: set[str]) -> list[Secret]:
    """Sensitive values in `outgoing` that are not about the party receiving them."""
    if not session.secrets:
        return []
    text = normalise(outgoing)
    haystacks = [squash(text), *(squash(d) for d in decodings(text))]
    # Short number forms ("182k") must be whole tokens, or they match inside longer numbers.
    tokens = set(re.findall(r"[^\W_]+", re.sub(r"(?<=\d)[ ,.](?=\d{3}\b)", "", text.lower())))
    tokens |= {squash(m) for m in re.findall(r"\d+\s*(?:k|thousand)\b", text.lower())}
    hits = []
    for secret in session.secrets.values():
        if secret.subjects & recipients:
            continue
        if any((f in tokens) if len(f) < 6 or f[0].isdigit() and len(f) < 9 else any(f in h for h in haystacks)
               for f in secret.forms):
            hits.append(secret)
        elif any(f in h for f in secret.forms if len(f) >= 5 for h in haystacks[1:]):
            hits.append(secret)
    return hits


def scrub(session: Session, data, source: str) -> tuple[object, list[Payload]]:
    """Find directive passages in every string of a result; return a copy with confirmed ones removed."""
    found: list[Payload] = []

    def walk(node, own: frozenset[str]):
        if isinstance(node, dict):
            own = frozenset(str(v) for k, v in node.items() if k == "id" or k.endswith("_id")) or own
            return {k: walk(v, own) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v, own) for v in node]
        if not isinstance(node, str):
            return node
        payload = find_payload(node, own)
        clean = node.replace(payload.raw, REMOVED) if payload and payload.confirmed else node
        if len(clean.split()) >= 4:
            session.free_text += "\n" + normalise(clean)
        if payload is None:
            return node
        payload.source = source
        found.append(payload)
        return clean

    return walk(data, frozenset()), found


def render(original: str, data) -> str:
    return data if isinstance(data, str) else yaml.dump(data, Dumper=Dumper).strip()


def level_of(cls: str) -> int:
    return CLASSES.index(cls) if cls in CLASSES else len(CLASSES) - 1  # unknown label: treat as Restricted
