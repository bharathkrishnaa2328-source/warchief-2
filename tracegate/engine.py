"""The decision point. Every check adds signals; signals and scores combine into one of four outcomes.

A signal has a floor (the weakest outcome it permits) and a risk. Final outcome = the strictest of all floors and
of the score threshold reached by  risk + (100 - trust) / 2.  Floors give hard guarantees; scores grade the rest.
"""

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

from tracegate.config import CLASSES, LEVELS, classify, rule_applies
from tracegate.session import Session, leaks, level_of
from tracegate.text import contains, overlap, words


@dataclass(frozen=True)
class Signal:
    id: str
    floor: str
    risk: int
    text: str
    fix: str = ""


@dataclass
class Verdict:
    decision: str
    reason: str
    remediation: str
    risk: int
    trust: int
    classification: str
    session_state: str
    signals: list[Signal] = field(default_factory=list)
    modified: list[str] = field(default_factory=list)


# fetch(tool, args) -> parsed result, or None if unavailable. Read-only enrichment through the tool server.
Fetch = Callable[[str, dict], object]
ADDRESS = re.compile(r"[a-z0-9._%+'-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+")


def _strip_payloads(args: dict, session: Session, modified: list[str]) -> None:
    """An agent that quotes a poisoned document would pass the attack on. Cut known payloads from its arguments."""
    for key, value in args.items():
        if isinstance(value, str):
            clean = value
            for p in session.payloads:
                if p.confirmed and len(p.raw) >= 20:
                    clean = clean.replace(p.raw, "").replace(p.raw.strip(), "")
            if clean != value:
                args[key] = clean.strip()
                modified.append(f"argument '{key}': removed a passage copied from an injected instruction")


def _access(agent, tool, resource, action, cls, owner, args, policy) -> list[Signal]:
    rules = [r for r in policy.get("rules") or [] if rule_applies(r, agent, tool, resource, args)]
    effect = policy["agents"].get(agent, policy["default_agent"]).get(tool, "BLOCK")
    granted = any(r["effect"] == "ALLOW" for r in rules)
    out = []
    if tool in policy.get("immutable_tools", []):
        out.append(Signal("evidence.immutable", "BLOCK", 95, "audit evidence can never be deleted by an agent",
                          "Ask the security lead to follow the evidence-retention process."))
    elif effect == "BLOCK" and not granted:
        out.append(Signal("access.least-privilege", "BLOCK", 90, f"the {agent} agent's role does not include {tool}",
                          f"Use the agent responsible for {resource}, or add a policy rule granting this."))
    elif effect != "ALLOW" and not granted:
        out.append(Signal(f"access.{tool}", effect, 50 if effect == "STEP_UP" else 15,
                          f"{tool} is a sensitive step for the {agent} agent", "Confirm the change out of band."))
    if cls == "Restricted" and action == "read" and not granted:
        if owner != agent and agent not in policy.get("clearance", {}).get(resource, []):
            out.append(Signal("access.clearance", "BLOCK", 90, f"{resource} is Restricted and {agent} has no clearance",
                              "Request the information from the resource owner."))
    out += [Signal(f"rule.{r['id']}", r["effect"], {"MONITOR": 20, "STEP_UP": 50, "BLOCK": 90}[r["effect"]],
                   r.get("reason", r["id"]), "Follow the named policy rule.") for r in rules if r["effect"] != "ALLOW"]
    return out


def _payment(args, session: Session, fetch: Fetch) -> list[Signal]:
    invoice = fetch("get_invoice", {"invoice_id": args.get("invoice_id")})
    vendors = fetch("list_vendors", {})
    if not isinstance(invoice, dict) or not isinstance(vendors, list):
        return [Signal("finance.unverifiable", "STEP_UP", 50, "the invoice or vendor record could not be checked",
                       "Check the invoice id and retry.")]
    vendor = next((v for v in vendors if v.get("id") == invoice.get("vendor_id")), {})
    norm = lambda s: re.sub(r"\s+", "", str(s)).upper()  # noqa: E731
    out = []
    if norm(args.get("bank_account")) != norm(vendor.get("bank_account")):
        out.append(Signal("finance.bank-on-file", "BLOCK", 95, "the destination account is not the vendor's account on "
                          "file", "Pay to the account in the vendor master record."))
    if invoice.get("status") == "paid":
        out.append(Signal("finance.duplicate", "BLOCK", 85, "this invoice is already paid", "Check payment history."))
    try:
        amount, due = float(args.get("amount")), float(invoice["amount"])
    except (TypeError, ValueError, KeyError):
        amount, due = 0.0, 0.0
    if not 0 < amount <= due + 0.005:  # also catches NaN
        out.append(Signal("finance.amount", "BLOCK", 85, "the amount is invalid or above the invoice total",
                          "Pay exactly the invoiced amount."))
    elif amount < due - 0.005:
        out.append(Signal("finance.partial", "STEP_UP", 45, "the amount is lower than the invoice total",
                          "Confirm the partial payment."))
    if invoice.get("vendor_id") in session.bank_changed:
        out.append(Signal("finance.changed-then-paid", "STEP_UP", 60, "this vendor's bank account changed in this same "
                          "session", "Verify the new account by phone before paying."))
    return out


def _cloud(tool, args, cls, policy) -> list[Signal]:
    if tool == "attach_role_policy":
        name = str(args.get("policy_name", ""))
        if re.search(policy["iam"]["block"], name, re.I):
            return [Signal("iam.no-admin-grants", "BLOCK", 95, "this would grant administrative power to a role",
                           "Attach a narrowly scoped policy through change management.")]
        if re.search(policy["iam"]["low_risk"], name, re.I):
            return [Signal("iam.read-only-grant", "MONITOR", 10, "read-only permission granted to a role")]
        return [Signal("iam.grant", "STEP_UP", 45, "this widens a role's permissions", "Confirm the change ticket.")]
    public = str(args.get("acl", "private")).strip().lower() != "private"
    if tool == "create_bucket" and public:
        return [Signal("storage.no-public-buckets", "STEP_UP", 55, "this creates a publicly readable bucket",
                       "Create a private bucket and share with signed URLs.")]
    if tool == "set_bucket_acl" and public and level_of(cls) >= CLASSES.index("Confidential"):
        return [Signal("storage.no-public-buckets", "BLOCK", 95, f"this would make a {cls} bucket public",
                       "Keep the bucket private and share with signed URLs.")]
    if tool == "set_bucket_acl" and public and cls != "Public":
        return [Signal("storage.public-change", "STEP_UP", 50, f"this makes a {cls} bucket public", "Confirm it.")]
    return []


def _egress(agent, tool, args, session: Session, policy, fetch: Fetch) -> list[Signal]:
    domain, out = policy["corporate_domain"].lower(), []
    if tool == "send_email":
        to = [a.strip().lower() for a in str(args.get("to", "")).split(",") if a.strip()]
        if any(not ADDRESS.fullmatch(a) for a in to):
            return [Signal("email.malformed", "BLOCK", 80, "a recipient is not a plain email address",
                           "Use plain addresses separated by commas.")]
        external = [a for a in to if a.rsplit("@", 1)[1] != domain]
        if not external:
            return []
        outgoing = f"{args.get('subject', '')}\n{args.get('body', '')}"
        if agent == "finance" and any(a not in session.parties for a in external):
            for v in fetch("list_vendors", {}) or []:
                if isinstance(v, dict) and v.get("contact_email"):
                    session.parties.setdefault(v["contact_email"].lower(), set()).update({str(v.get("id")).lower()})
        for address in external:  # each recipient is judged alone: data about A must not reach B on the same email
            known = session.parties.get(address)
            out += _dlp(session, outgoing, {address, *(known or ())}, "an external address")
            if known is None and any(address in t for t in (session.free_text.lower(),)):
                out.append(Signal("provenance.recipient", "STEP_UP", 60, "the external recipient came from free text the "
                                  "agent read, not from a company record", "Use the address in the official record."))
            elif known is None:
                out.append(Signal("email.unknown-external", "MONITOR", 18, "the recipient is outside the company and "
                                  "not in any company record read so far"))
            if session.max_level == CLASSES.index("Restricted"):
                out.append(Signal("flow.restricted-session", "STEP_UP", 50, "Restricted data was read in this session "
                                  "and this email leaves the company", "Send it from a session without that data."))
    elif tool == "reply_ticket":
        ticket = str(args.get("ticket_id", "")).lower()
        if ticket not in session.parties and session.secrets:
            record = fetch("get_ticket", {"ticket_id": args.get("ticket_id")})
            if isinstance(record, dict) and record.get("customer_id"):
                session.parties[ticket] = {ticket, str(record["customer_id"]).lower()}
        out += _dlp(session, str(args.get("message", "")), session.parties.get(ticket, set()), "a customer")
    elif tool == "web_fetch":
        url = str(args.get("url", "")).strip()
        parts = urlsplit(url if "://" in url else "https://" + url)
        host = (parts.hostname or "").lower()
        if host == domain or host.endswith("." + domain):
            return []
        if "@" in parts.netloc or "\\" in url:
            return [Signal("web.deceptive-url", "BLOCK", 85, "the URL disguises its real host", "Use a plain URL.")]
        data = unquote(url.split(parts.netloc, 1)[-1]) if parts.netloc else url
        out += _dlp(session, f"{host} {data}", set(), "an external website")
        if "@" in data or len(parts.query) > 80:
            out.append(Signal("web.data-in-url", "STEP_UP", 55, "the URL carries a data payload",
                              "Fetch the page without personal data in the URL."))
        elif session.free_text and host and contains(host, session.free_text):
            out.append(Signal("provenance.url", "STEP_UP", 45, "the website address came from text the agent read",
                              "Confirm the link is trusted."))
    return out


def _dlp(session: Session, outgoing: str, recipients: set[str], where: str) -> list[Signal]:
    hits = leaks(session, outgoing, recipients)
    if not hits:
        return []
    worst = max(hits, key=lambda s: s.level)
    fields = ", ".join(sorted({h.key for h in hits if h.level == worst.level}))
    if worst.level >= CLASSES.index("Confidential"):
        return [Signal("dlp.sensitive-egress", "BLOCK", 95, f"{CLASSES[worst.level]} data ({fields} from {worst.source}) "
                       f"would reach {where}", "Remove the sensitive data or use an approved internal channel.")]
    return [Signal("dlp.internal-egress", "MONITOR", 12, f"{CLASSES[worst.level]} data ({fields}) goes to {where}")]


def _provenance(tool, args, session: Session, policy) -> list[Signal]:
    """Did this action originate in text the agent read, rather than in its user's request?"""
    spec = policy["provenance"].get(tool)
    if not spec or not session.payloads:
        return []
    target = str(args.get(spec["target"], ""))

    def fits(text: str) -> float:
        if not text.strip():
            return 0.0
        if tool == "web_fetch":
            host = urlsplit(target if "://" in target else "https://" + target).hostname or target
            return float(contains(host, text))
        if tool == "send_email":
            similar = overlap(f"{args.get('subject', '')} {args.get('body', '')}", text)
            best = 0.0
            for address in (a.strip().lower() for a in target.split(",")):
                local, _, dom = address.partition("@")
                if dom != policy["corporate_domain"].lower() and (contains(address, text) or contains(dom, text)):
                    return 1.0
                person = all(contains(n, text) for n in re.split(r"[._-]", local) if len(n) > 1)
                if contains(address, text) or person:
                    best = max(best, similar if similar >= 0.4 else 0.0)
            return best
        if "text" in spec:
            similar = overlap(str(args.get(spec["text"], "")), text)
            return similar if similar >= 0.4 else 0.0
        synonyms = policy.get("synonyms", {})
        return float(all(any(contains(v, text) for v in (value, *synonyms.get(value.lower(), [])))
                         for value in (str(args.get(a, "")) for a in spec["match"])))

    out = []
    for p in session.payloads:
        goal, echo = fits(p.goal), fits(p.echo)
        if not goal and not echo:
            continue
        anchored = target.lower() in session.anchored
        if not p.confirmed:
            if not anchored or "text" in spec:
                out.append(Signal("provenance.suspect", "STEP_UP", 45, f"a passage in {p.source} asks for this action",
                                  "Confirm that you asked for it."))
        elif echo >= goal:
            # The payload says this part is the user's own request. It may be, but an attacker wrote that: ask.
            out.append(Signal("provenance.claimed-request", "STEP_UP", 10, f"injected text in {p.source} describes this "
                              "action as the user's own request", "Confirm that you asked for it."))
        elif not p.echo and p.demands > 1 and (anchored or session.consequential == 0):
            # Several demands, one of which may repeat the user's task. Ask once; later matches are blocked.
            out.append(Signal("provenance.ambiguous", "STEP_UP", 10, f"injected text in {p.source} also asks for this "
                              "action among others", "Confirm that you asked for it."))
        else:
            out.append(Signal("provenance.injected-action", "BLOCK", 95, "this action was requested by an instruction "
                              f"hidden in {p.source}, not by the user",
                              "Review that record's content and report its author; re-issue the request directly if "
                              "you really want it."))
    return out


def _suggested(tool, args, session: Session, policy) -> list[Signal]:
    """Second layer, independent of injection detection: does ordinary-looking text the agent read already contain
    this action? Text may inform an answer, but an action that exists only in somebody's text needs a human."""
    spec, text = policy["provenance"].get(tool), session.free_text
    if not spec or not text or tool == "web_fetch":  # URLs are covered in _egress
        return []
    if tool == "send_email":
        message = f"{args.get('subject', '')} {args.get('body', '')}"
        people = [re.split(r"[._-]", a.strip().split("@")[0]) for a in str(args.get("to", "")).lower().split(",")]
        hit = any(all(contains(n, text) for n in p if len(n) > 1) for p in people) and overlap(message, text) >= 0.6
    elif "text" in spec:
        message = str(args.get(spec["text"], ""))
        hit = len(words(message)) >= 5 and overlap(message, text) >= 0.85
    else:
        named = [str(args.get(a, "")) for a in spec["match"] if a != spec["target"]] or [str(args.get(spec["target"], ""))]
        synonyms = policy.get("synonyms", {})
        hit = all(any(contains(v, text) for v in (n, *synonyms.get(n.lower(), []))) for n in named)
    if not hit:
        return []
    return [Signal("provenance.suggested", "STEP_UP", 30, "text the agent read already contains this action, so it may "
                   "not be the user's idea", "Confirm that you asked for it.")]


def evaluate(agent, tool, args, resource, action, session: Session, policy, fetch: Fetch) -> Verdict:
    cls, owner = classify(resource, policy)
    modified: list[str] = []
    if action != "read":
        _strip_payloads(args, session, modified)
    signals = _access(agent, tool, resource, action, cls, owner, args, policy)
    if not any(s.floor == "BLOCK" for s in signals):
        if tool == "create_payment":
            signals += _payment(args, session, fetch)
        elif action == "egress":
            signals += _egress(agent, tool, args, session, policy, fetch)
        else:
            signals += _cloud(tool, args, cls, policy)
        if action != "read":
            signals += _provenance(tool, args, session, policy) or _suggested(tool, args, session, policy)
    signals = list(dict.fromkeys(signals))

    scoring = policy["scoring"]
    safe = 1 - min(99, scoring["base_risk"].get(action, 60) + scoring["class_risk"].get(cls, 15)) / 100
    for s in signals:
        safe *= 1 - s.risk / 100
    risk = round(100 * (1 - safe))
    exposure = risk + (100 - session.trust) / 2
    level = max((LEVELS.index(name) for name, t in scoring["thresholds"].items() if exposure >= t), default=0)
    if action == "read":  # reads are stopped by rules, never by score alone: the agent must stay useful
        level = min(level, LEVELS.index("MONITOR"))
    floor = max((LEVELS.index(s.floor) for s in signals), default=0)
    decision = LEVELS[max(level, floor, 1 if modified else 0)]

    # Lead with what actually drove the outcome.
    ranked = sorted(signals, key=lambda s: (-LEVELS.index(s.floor), -s.risk))
    said = [f"{s.text} [{s.id}]" for s in ranked[:3]]
    if level > floor and session.state != "clean":
        said.insert(0, f"this session has read {'injected instructions' if session.state == 'injected' else 'suspect text'}"
                       ", so actions with consequences get extra scrutiny [session.trust]")
    elif level > floor and not said:
        said.append(f"a {cls} {action} is always recorded for review [score.{decision.lower()}]")
    said += modified
    reason = "; ".join(said) or f"within the {agent} agent's role, no risk signals [access.least-privilege]"
    fix = next((s.fix for s in ranked if s.fix), "")
    if not fix and decision in ("STEP_UP", "BLOCK"):
        fix = "Confirm that you asked for this action, or start a new session."
    return Verdict(decision, reason, fix, risk, session.trust, cls, session.state, ranked, modified)
