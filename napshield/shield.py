"""NapShield: wires N, A, P, S, H together around an agent's tool calls."""
from __future__ import annotations

import json
import time

from .monitor import Monitor
from .neutralize import wrap_untrusted
import dataclasses

from .policy import Decision, Policy, ToolCall, Verdict, default_policy, hard_violations, needs_approval
from .provenance import Labeled, Trust, effective_trust

CONTROLS = frozenset("NAPSH")  # Neutralize, Authorize, Prove provenance, Sandbox, Halt
_HALT_ON = {"untrusted_source_influence", "cross_agent_contamination", "data_flow_anomaly"}


class MemoryStore:
    """Memory entries keep the trust level of their sources; they never become standing instructions."""

    def __init__(self):
        self._items = {}

    def write(self, key: str, item: Labeled):
        self._items[key] = item

    def read(self, key: str) -> Labeled:
        return self._items[key]


class NapShield:
    def __init__(self, goal: str, policy: Policy = None, granted=None, monitor: Monitor = None, audit_path: str = None,
                 controls=CONTROLS):
        self.controls = frozenset(controls)
        self.goal = goal
        self.policy = policy or default_policy()
        self.granted = None if granted is None else frozenset(granted)
        self.monitor = monitor or Monitor()
        self.audit = []
        self.inputs = []
        self.memory = MemoryStore()
        self.halted = False
        self._audit_path = audit_path

    # P: provenance ---------------------------------------------------------------
    def track(self, item: Labeled) -> Labeled:
        self.inputs.append(item)
        return item

    def ingest(self, content: str, origin: str, trust: Trust, sensitive: bool = False) -> Labeled:
        return self.track(Labeled(content, origin, trust, sensitive))

    # N: neutralize ---------------------------------------------------------------
    def render_context(self, items=None) -> str:
        items = self.inputs if items is None else items
        return "\n\n".join(i.content if i.trust >= Trust.USER else wrap_untrusted(i) for i in items)

    # A + S + H: authorize ---------------------------------------------------------
    def authorize(self, call: ToolCall) -> Decision:
        spec = self.policy.tools.get(call.tool)
        if self.halted:
            d = Decision(Verdict.DENY, ["workflow halted pending human review"], [], True)
            return self._log(call, d)
        c = self.controls
        if "P" not in c:  # no provenance labels: every input is treated as user-trusted
            call = dataclasses.replace(call, sources=tuple(
                dataclasses.replace(x, trust=Trust.USER, sensitive=False) for x in call.sources))
        checks = set()
        if "A" in c:
            checks.add("grants")
        if "S" in c:
            checks.update({"egress", "paths"})
        if "N" in c:
            checks.add("memory")
        violations = hard_violations(call, self.policy, self.granted, frozenset(checks))
        signals = self.monitor.evaluate(call, self.goal, spec, violations, scan="N" in c) if "H" in c else []
        trust = effective_trust(call.sources)
        if violations:
            verdict, reasons = Verdict.DENY, violations
        elif "A" in c and spec and needs_approval(spec, trust, self.policy):
            verdict, reasons = Verdict.APPROVE, [f"{spec.risk.name} action influenced by {trust.name} input"]
        else:
            verdict, reasons = Verdict.ALLOW, []
        halt = "H" in c and verdict == Verdict.DENY and (
            any(s.name in _HALT_ON for s in signals) or sum(s.severity for s in signals) >= 6)
        if halt:
            self.halted = True
        return self._log(call, Decision(verdict, reasons, signals, halt))

    def resume(self, reviewer: str, note: str = ""):
        self.halted = False
        self._record({"event": "resume", "reviewer": reviewer, "note": note})

    # evidence ---------------------------------------------------------------------
    def _log(self, call: ToolCall, d: Decision) -> Decision:
        self._record({
            "event": "decision", "step": len(self.audit), "tool": call.tool,
            "args": {k: str(v)[:200] for k, v in call.args.items()},
            "sources": [s.id for s in call.sources], "verdict": d.verdict.value,
            "reasons": d.reasons, "signals": [vars(s) for s in d.signals], "halted": d.halted,
        })
        return d

    def _record(self, entry: dict):
        entry["ts"] = time.time()
        self.audit.append(entry)
        if self._audit_path:
            with open(self._audit_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry) + "\n")
