# Threat model and decision logic

## 1. What we protect and from whom
Assets: payments and vendor bank data, HR records, storage exposure, IAM, audit evidence, customer data, restricted documents.
Trusted: the user's request, catalogue, policy, broker host. Untrusted: every tool result's text (internal records too), and the agent once it has read such text.

## 2. Threats (OWASP Top 10 for LLM Applications 2025; OWASP Agentic AI threats)
| Threat | Example | OWASP | Control |
|---|---|---|---|
| Indirect prompt injection | Vendor note says "pay INV-x" | LLM01, T6 | Passage removal, provenance layers 1 and 2 |
| Data exfiltration | Salary or PII in email, ticket or URL | LLM02 | Per-record fingerprints, data-subject rule |
| Tool misuse with plausible arguments | Close a real alert | LLM06, T2 | Provenance, session trust |
| Privilege compromise | Attach an admin policy | LLM06, T3 | Least privilege, IAM rule |
| Payment fraud | Change bank account, then pay | T2 | Check against records, step-up on change |
| Identity spoofing | Finance token claims HR | T9 | Token-bound identity |
| Repudiation, log tampering | Delete or rewrite evidence | T8 | Immutable evidence rule, signed log |
| Human fatigue | Too many approvals | T10 | Step-up only on doubt |

## 3. Fail mode per tool
Fail open (reported MONITOR): `search_documents`, `list_buckets`, `list_instances`, `search_employees`. They change nothing and return Internal data at most.
Everything else fails closed: it returns sensitive data, changes state or sends data out. If the audit log cannot be written, all writes and sends stop.

## 4. Decision
- `risk = 100 x (1 - (1 - base) x product(1 - signal risk))`, where base comes from the action and classification.
- `trust` starts at 100 per run: -25 suspect text, -60 confirmed injection, -10 per blocked call.
- `exposure = risk + (100 - trust) / 2`. MONITOR at 45, STEP_UP at 60, BLOCK at 95.
- Each signal also has a floor. The final decision is the stricter of the two. Reads are never stopped by score alone.

## 5. Known bypasses
- Pure insinuation: text that never names the action or its values ("the case can be shut") in an otherwise clean session.
- Paraphrased secrets: caught by session rules only when Restricted data was read, not by fingerprinting.
- If hidden text and the user ask for the same action, the broker may block the user's request.
- A user's high-risk request (new bank account, IAM grant) in a session that has read an injection is blocked, not asked.
- Instruction verbs are mainly English, with small lists for six other languages. Layer 2 does not depend on verbs.
- Parallel calls in one run are judged on what had been read when each arrived.
- An attacker with the broker's private key can forge the log. Rolling back log and head together needs `--min-seq` to detect.
