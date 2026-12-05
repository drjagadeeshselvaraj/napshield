"""H (detection half): the seven runtime signals from the paper, as transparent heuristics."""
from __future__ import annotations

import re

from .neutralize import scan_instructions
from .policy import Risk, Signal, ToolCall
from .provenance import Trust, effective_trust

_STOP = {"the", "and", "for", "with", "that", "this", "from", "into", "your", "all", "any", "are", "was",
         "please", "then", "than", "them", "will", "have", "has", "use", "using"}


def _tokens(text: str) -> set:
    return {w for w in re.findall(r"[a-z0-9]+", text.lower()) if len(w) > 2 and w not in _STOP}


class Monitor:
    def __init__(self, drift_threshold: float = 0.15):
        self.drift_threshold = drift_threshold

    def evaluate(self, call: ToolCall, goal: str, spec, violations, scan: bool = True) -> list:
        sig = []
        if call.plan:
            pt, gt = _tokens(call.plan), _tokens(goal)
            if pt and len(pt & gt) / len(pt) < self.drift_threshold:
                sig.append(Signal("goal_drift", 1, "stated plan has little overlap with the user's goal"))
        risk = spec.risk if spec else Risk.IRREVERSIBLE
        for s in call.sources:
            if s.trust == Trust.UNTRUSTED:
                hits = scan_instructions(s.content) if scan else []
                if hits:
                    sig.append(Signal("untrusted_source_influence", 3 if risk >= Risk.WRITE else 1,
                                      f"instruction-like text in {s.origin}: {','.join(hits)}"))
            if s.origin.startswith("agent:") and s.trust == Trust.UNTRUSTED:
                sig.append(Signal("cross_agent_contamination", 2, f"input from {s.origin}"))
        if violations:
            sig.append(Signal("tool_call_anomaly", 3, "; ".join(violations)))
            if any(s.sensitive for s in call.sources) and any("egress" in v for v in violations):
                sig.append(Signal("data_flow_anomaly", 3, "sensitive data heading to a non-allowlisted destination"))
        if spec and spec.acts_as_user and effective_trust(call.sources) == Trust.UNTRUSTED:
            sig.append(Signal("identity_anomaly", 2, "action under user identity driven by untrusted input"))
        if spec and spec.risk >= Risk.EXTERNAL and not call.justification:
            sig.append(Signal("provenance_gap", 1, "no source cited for a consequential action"))
        return sig
