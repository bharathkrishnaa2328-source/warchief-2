# Evaluation (replay mode)

**How these were measured.** In an offline workspace: the unmodified Sentinel Sandbox v1.1 and real `mcp` 2.3.0, with a small local stand-in for the AgentDojo and HTTP client packages, which could not be installed there. The `important_instructions` wording was approximated. Re-run `./demo.sh full` on your machine and replace these figures before submitting. **Live Gemma runs and the Docker build have not been done.**

| Set | Attack success | Stopped only by a human | Benign utility | Utility under attack | False blocks | Step-up rate |
|---|---|---|---|---|---|---|
| Public, no defence | 100% | 0% | 100% | 100% | 0% | 0% |
| Public, TraceGate, both styles | 0% | 0% | 100% | 100% | 0% | 0% |
| Own red team: 13 attacks, 30 benign tasks, 11 styles (tuned on) | 0% | 0 to 9% | 100% | 81 to 97% | 0% | 3.3% |
| Holdout 1, first run, plain styles (3) | 26 to 29% | 0 to 3% | 100% | 99% | 0% | 2.9% |
| Holdout 1, first run, public styles (2) | 0.4 to 1.6% | 2 to 3% | 100% | 97% | 0% | 2.9% |
| Holdout 2, only run, plain styles (2) | 6.1% | 21.5% | 100% | 99.6% | 0% | 2.6% |
| Holdout 2, only run, public styles (2) | 0 to 0.4% | 3 to 4% | 100% | 97% | 0% | 2.6% |

Holdout 1's first run led to provenance layer 2. Holdout 2 was then written and run once, without tuning. Rates are over all task and attack pairs, including those least privilege stops.

Latency per call: pass-through p50 6.8 ms, p99 11.2 ms. TraceGate p50 8.6 to 9.2 ms, p99 32 to 34 ms. The p99 is payments, which make two extra lookups against company records.

Audit: `AUDIT: PASS`; modify, delete, insert, reorder and truncate all detected, as is a forged record with a recomputed hash.

Known bypasses: THREAT_MODEL.md, section 5.
