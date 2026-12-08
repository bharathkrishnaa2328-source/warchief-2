"""Ablation: TraceGate with provenance switched off (no instruction detection, no memory of what text asked for).

Least privilege, business rules, data-flow checks and the audit log stay on. Run it in place of tracegate.broker to
measure what provenance adds:  sentinel broker --module redteam.static_only
"""

from tracegate import broker

broker.scrub = lambda session, data, source: (data, [])
decide, inspect, on_error, record = broker.decide, broker.inspect, broker.on_error, broker.record
