"""NAP-Shield: a reference implementation of layered containment for AI-agent hijacking ("agentnap")."""
from .monitor import Monitor
from .neutralize import scan_instructions, wrap_untrusted
from .policy import Decision, Policy, Risk, Signal, ToolCall, ToolSpec, Verdict, default_policy
from .provenance import Labeled, Trust, derive, effective_trust
from .shield import MemoryStore, NapShield

__version__ = "0.2.1"
__all__ = ["NapShield", "Monitor", "MemoryStore", "Policy", "ToolSpec", "ToolCall", "Risk", "Verdict",
           "Decision", "Signal", "Labeled", "Trust", "derive", "effective_trust", "default_policy",
           "scan_instructions", "wrap_untrusted"]
