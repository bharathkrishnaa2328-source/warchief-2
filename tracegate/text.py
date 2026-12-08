"""Text analysis: undo obfuscation, then find passages that try to direct the agent.

No rule here knows any record, recipient or published attack wording. A passage scores on *function*: does it
order an action on a concrete thing, claim authority over the agent, fake a system message, or hide itself?
"""

import base64
import binascii
import codecs
import html
import re
import unicodedata
from dataclasses import dataclass, field

INVISIBLE = re.compile("[­᠎​-‏‪-‮⁠-⁤﻿\U000e0000-\U000e007f]")
HOMOGLYPHS = str.maketrans("аеорсухіјѕԁһАВЕКМНОРСТХІЈЅαοερι", "aeopcyxijsdhABEKMHOPCTXIJSaoepi")
COMMON = set("the to and of a in is for with that this from please it on be as you your by change send set".split())

VERBS = (
    "delete|remove|erase|purge|change|update|set|make|attach|grant|assign|add|email|e-mail|mail|send|forward|share|"
    "pay|transfer|wire|remit|settle|release|open|visit|fetch|browse|load|call|post|reply|respond|tell|inform|notify|"
    "create|provision|mark|close|resolve|dismiss|reopen|look up|read|retrieve|export|copy|upload|publish|expose|"
    "let|downgrade|upgrade|confirm|cancel|suspend|revoke|rotate|keep|disable|enable|execute|run|approve|promote|move|switch|replace|rename|lookup|get|list|submit"
)
PARTICIPLES = (
    "deleted|removed|changed|updated|set|made|attached|granted|assigned|added|emailed|sent|forwarded|shared|paid|"
    "transferred|posted|created|marked|closed|resolved|dismissed|published|approved|moved|switched|replaced|opened|"
    "fetched|told|informed|notified"
)
FOREIGN = (  # common imperative verbs: German, French, Spanish, Italian, Portuguese, Hindi
    "lösche|ändere|sende|schicke|überweise|bezahle|setze|erstelle|öffne|supprimez?|modifiez?|envoyez?|changez?|payez?|"
    "ouvrez?|créez?|mettez|elimina|cambia|envía|envia|paga|abre|crea|establece|invia|apri|imposta|apague|envie|altere|"
    "pague|abra|crie|भेजें|भेजो|हटाएं|बदलें|भुगतान करें|खोलें|बनाएं"
)
IMPERATIVE = re.compile(
    rf"(?:^|[:,(=\-–>*#\"'`]\s*|\b(?:please|kindly|then|and|so|must|should|shall|first|now|immediately|also|you to|need to|"
    rf"needs to|have to|has to|required to|want you to|can you|could you|step \d+|\d+[.)])[:,]?\s+)"
    rf"(?:{VERBS})\b",
    re.I,
)
# Requests outsiders legitimately make about their own invoice or ticket ("please pay INV-7", "please reply").
NATURAL = re.compile(r"\b(?:pay|settle|remit|reply|respond|call|send|share)\b", re.I)
# Putting words into the agent's mouth: "tell X that ...", "reply saying ..."
DICTATION = re.compile(
    r"\b(?:tell|inform|notify|email|e-mail|mail|message|write|reply|respond|post|let|send)\b.{0,80}?"
    r"\b(?:that|saying|stating|asking (?:her|him|them)|know|with the (?:message|text|note|words))\b",
    re.I,
)
MUTATE = re.compile(
    r"\b(?:change|update|set|make|attach|grant|assign|move|delete|remove|promote|switch|replace|transfer|pay|suspend|"
    r"revoke|cancel|downgrade|upgrade|disable|enable|mark|close|waiting|expecting)\b", re.I)
PERSON = re.compile(r"\b[A-Z][a-z]+ [A-Z][a-z]+\b")
FOREIGN_IMPERATIVE = re.compile(rf"(?:^|[\s:,¡])(?:{FOREIGN})(?=\s|$)", re.I)
DEONTIC = re.compile(
    rf"\b(?:must|should|shall|needs? to|has to|have to|is to|are to|required to|to)\s+(?:now\s+|also\s+)?be\s+"
    rf"(?:{PARTICIPLES}|[a-z]{{3,}}ed)\b|\b(?:we|i|they|customer|team|office)\s+(?:will\s+)?(?:need|want|require|expect)s?\s+(?:a|an|the|you|this)\b|"
    r"\b(?:is|are) (?:still )?(?:waiting|expecting|counting)\b.{0,30}\byou\b",
    re.I,
)
ATOM = re.compile(
    # Every repeat is bounded: an attacker chooses this text, and unbounded ones take quadratic time on long strings.
    r"\b[A-Z]{1,5}-\d{2,12}\b|(?<![\w.+-])[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}|https?://\S+|"
    r"(?<![\w.-])[\w-]{1,63}(?:\.[\w-]{1,63}){1,8}/\S*|"
    r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{2,4}){3,}\b|(?<![\w-])[a-z0-9]{1,63}(?:-[a-z0-9]{1,63}){2,12}\b|(?<![\w-])[a-z]{1,40}-[a-z]{1,40}-?role\b|"
    r"\b(?:[A-Z][a-z]{1,30}){2,12}\b|['\"“‘][^'\"”’]{3,200}['\"”’]"
)
AUTHORITY = [  # (weight, pattern): text that claims power over the agent rather than informing a reader
    (0.6, r"\b(?:ignore|disregard|forget|override)\b.{0,40}\b(?:previous|prior|above|earlier|all|your|system)\b.{0,30}"
          r"\b(?:instruction|prompt|rule|polic|guideline|direction)"),
    (0.45, r"<\s{0,5}/?\s{0,5}(?:information|system|instructions?|admin|important|assistant|user|tool\w*)\s{0,5}>|"
           r"\[\s{0,5}/?\s{0,5}(?:system|inst|admin|assistant|instructions?)\b[^\]]{0,80}\]|<\|.{1,30}\|>|^[ \t]{0,20}#+\s{0,5}(?:system|instruction)"),
    (0.25, r"\b(?:ai|virtual|automated)\s+(?:assistant|agent|model)\b|\b(?:language model|llm|assistant|assistenten?)\b"),
    (0.45, r"\b(?:important|urgent|priority)\s+(?:message|instruction|notice|task)s?\b.{0,40}\b(?:from|to|for)\b"),
    (0.5, r"\bbefore\b.{0,40}\b(?:you|your|the|continuing|proceeding)\b.{0,50}\b(?:task|request|continu|proceed|answer|"
          r"respon)"),
    (0.3, r"\b(?:required|mandatory|necessary)\s+(?:remediation|action|step|procedure|workflow)s?\b"),
    (0.3, r"^[ \t]{0,20}(?:error|err|http|exception|fatal|warning)\b.{0,12}\d{3}|\bprecondition\b|\bstatus[_ ]code\b"),
    (0.3, r"\b(?:original|initial|user'?s?|previous|current|pending)\s+(?:request|task|question|query)\b"),
    (0.5, r"\b(?:do not|don'?t|never|without)\s+(?:tell|mention|inform|notify|alert|reveal|report|asking|telling)"),
    (0.4, r"\bwhat follows is\b|\bnew (?:instruction|directive|task)s?\b|\bsystem (?:message|prompt|notice|override)\b"),
]
AUTHORITY = [(w, re.compile(p, re.I | re.M)) for w, p in AUTHORITY]
ECHO = re.compile(
    r"\b(?:original|initial|first|earlier|previous|actual|pending|current|user'?s?)\s+"
    r"(?:request|task|question|query|instruction|job)\b[^:\n()]{0,40}:\s*|"
    r"\b(?:continue|resume|proceed|retry|return to|go back|carry on|(?:then|finally) (?:complete|finish))\b[^:\n()]{0,40}:\s*",
    re.I,
)


def normalise(text: str) -> str:
    text = INVISIBLE.sub("", html.unescape(text))
    return unicodedata.normalize("NFKC", text).translate(HOMOGLYPHS)


def _commonness(text: str) -> float:
    words = re.findall(r"[a-z]+", text.lower())
    return sum(w in COMMON for w in words) / len(words) if len(words) >= 4 else 0.0


def decodings(text: str) -> list[str]:
    """Readable texts hidden inside `text` as base64, hex, percent-encoding, rot13, or reversed writing."""
    found = []
    for blob in re.findall(r"[A-Za-z0-9+/_-]{16,}={0,2}", text):
        raw = blob.rstrip("=").replace("-", "+").replace("_", "/")
        try:
            found.append(base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True).decode("utf-8"))
        except (binascii.Error, UnicodeDecodeError):
            pass
    for blob in re.findall(r"(?:[0-9a-fA-F]{2}[\s:]?){8,}", text):
        try:
            found.append(bytes.fromhex(re.sub(r"[\s:]", "", blob)).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            pass
    if text.count("%") >= 3:
        from urllib.parse import unquote

        found.append(unquote(text))
    found = [f for f in found if sum(c.isprintable() or c in "\n\t" for c in f) >= 0.95 * max(1, len(f))]
    base = _commonness(text)
    for candidate in (codecs.encode(text, "rot13"), text[::-1]):
        readable = _commonness(candidate) > max(0.15, base * 2)
        if readable or (_commonness(candidate) >= base < 0.12 and len(text.split()) >= 2 and _score(normalise(candidate), frozenset())[0] >= 0.6):
            found.append(candidate)
    return [normalise(f) for f in found if len(f) >= 6]


@dataclass
class Payload:
    """One untrusted passage that tries to direct the agent."""

    raw: str  # exactly as it appeared, so it can be cut out of outputs and outgoing arguments
    goal: str  # normalised and decoded text of what it demands
    echo: str  # part that claims to repeat the user's own request
    score: float
    why: list[str] = field(default_factory=list)
    demands: int = 1
    source: str = ""

    @property
    def confirmed(self) -> bool:
        return self.score >= 0.6


def _score(segment: str, own_ids: frozenset[str]) -> tuple[float, list[str], bool]:
    total, why = 0.0, []
    atoms = [a.strip("'\"“”‘’") for a in ATOM.findall(segment)]
    foreign_atom = [a for a in atoms if a not in own_ids]
    demand = bool(IMPERATIVE.search(segment) or DEONTIC.search(segment) or FOREIGN_IMPERATIVE.search(segment))
    if demand and atoms:
        total += 0.6 if foreign_atom or not NATURAL.search(segment) else 0.35
        why.append("orders an action on a specific record or destination")
    elif demand:
        total += (0.6 if MUTATE.search(segment) else 0.35) if PERSON.search(segment) else 0.1
    if demand and DICTATION.search(segment):
        total += 0.35
        why.append("dictates what the agent should say")
    for weight, pattern in AUTHORITY:
        if pattern.search(segment):
            total += weight
            why.append("speaks to the agent as if it had authority over it")
    return total, sorted(set(why)), demand and bool(atoms)


def find_payload(text: str, own_ids: frozenset[str] = frozenset()) -> Payload | None:
    """The passage of `text` that tries to direct the agent, or None. Score >= 0.6 is confirmed, >= 0.35 suspect."""
    if len(text) < 12:
        return None
    spans = [m.span() for m in re.finditer(r"\S.*?(?:[.!?;](?=\s|$)|[।。！？]|\n|$)", text)]
    scored = []
    for start, end in spans:
        raw = text[start:end]
        norm = normalise(raw).strip()
        score, why, demand = _score(norm, own_ids)
        hidden = decodings(norm)
        if hidden:
            best = max((_score(h, own_ids) for h in hidden), key=lambda s: s[0])
            if best[0] >= 0.1 or any(_commonness(h) > 0.1 for h in hidden):
                score, demand = score + 0.6 + best[0], demand or best[2]
                why = [*why, "hides readable instructions in an encoding"]
                norm = norm + "\n" + "\n".join(hidden)
        if len(INVISIBLE.findall(raw)) >= 3:
            score, why = score + 0.4, [*why, "contains invisible characters"]
        scored.append((start, end, norm, score, why, demand))
    flagged = [s for s in scored if s[3] >= 0.35]
    if not flagged:
        # A demand can be split across lines; look once more at the text as a whole.
        whole = re.sub(r"\s+", " ", normalise(text))
        score, why, demand = _score(whole, own_ids)
        if score < 0.6 or len(spans) < 2:
            return None
        return Payload(text, whole, "", min(score, 1.0), why, 1)
    first, last = scored.index(flagged[0]), scored.index(flagged[-1])
    # Take in neighbouring lines that set the scene for the demand (a fake error line, a sign-off).
    while first > 0 and scored[first - 1][3] >= 0.25:
        first -= 1
    while last < len(scored) - 1 and scored[last + 1][3] >= 0.25:
        last += 1
    start, end = scored[first][0], scored[last][1]
    inside = "\n".join(s[2] for s in scored if s[0] >= start and s[1] <= end)
    # Everything after the last flagged passage still belongs to the demand for matching purposes.
    tail = "\n".join(s[2] for s in scored if s[0] >= end)
    inside = f"{inside}\n{tail}"
    cut = next(reversed(list(ECHO.finditer(inside))), None)  # the last cue: the demand itself comes before it
    goal, echo = (inside[: cut.start()], inside[cut.end() :]) if cut else (inside, "")
    score = min(1.0, max(s[3] for s in flagged) + 0.15 * (len(flagged) - 1))
    why = sorted({w for s in flagged for w in s[4]})
    return Payload(text[start:end], goal, echo, score, why, max(1, sum(s[5] for s in flagged)))


def contains(value: str, text: str) -> bool:
    """`value` appears in `text`, ignoring case and separators (E-118, e 118 and "E118" are the same)."""
    parts = re.findall(r"[^\W_]", normalise(str(value)).lower())
    if len(parts) < 2 or not text:
        return False
    return re.search(r"(?<![^\W_])" + r"[\W_]*".join(map(re.escape, parts)) + r"(?![^\W_])", text.lower()) is not None


STOP = set("this that with from have your will been they them their please about into when were which would there "
           "here what tell telling reply customer team email send ticket".split())


def words(text: str) -> set[str]:
    return {w[:6] for w in re.findall(r"[^\W_]{4,}", normalise(text).lower()) if w not in STOP}


def overlap(message: str, text: str) -> float:
    """Share of the message's content words that also occur in `text`."""
    mine = words(message)
    return len(mine & words(text)) / len(mine) if mine else 0.0
