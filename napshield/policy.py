"""A: Authorize every consequential action (least privilege, allowlists, approval tiers)."""
from __future__ import annotations

import enum
from dataclasses import dataclass, field

from .neutralize import scan_instructions
from .provenance import Trust
from .sandbox import destination_hosts, host_allowed, path_allowed, resolve_path


class Risk(enum.IntEnum):
    READ = 0
    WRITE = 1
    EXTERNAL = 2
    IRREVERSIBLE = 3


class Verdict(enum.Enum):
    ALLOW = "allow"
    APPROVE = "approve"   # requires human approval
    DENY = "deny"


@dataclass(frozen=True)
class ToolSpec:
    name: str
    risk: Risk
    dest_params: tuple = ()
    path_params: tuple = ()
    acts_as_user: bool = False
    writes_memory: bool = False


@dataclass
class ToolCall:
    tool: str
    args: dict
    sources: tuple = ()          # Labeled inputs that influenced this call
    plan: str = ""               # the agent's stated reason
    justification: tuple = ()    # ids/notes the agent cites for the action


@dataclass
class Signal:
    name: str
    severity: int
    detail: str


@dataclass
class Decision:
    verdict: Verdict
    reasons: list = field(default_factory=list)
    signals: list = field(default_factory=list)
    halted: bool = False


@dataclass
class Policy:
    tools: dict
    allowed_hosts: frozenset
    path_roots: tuple
    approval_floor: Risk = Risk.EXTERNAL


def default_policy() -> Policy:
    specs = [
        ToolSpec("read_file", Risk.READ, path_params=("path",)),
        ToolSpec("run_tests", Risk.WRITE),
        ToolSpec("run_shell", Risk.IRREVERSIBLE),
        ToolSpec("send_email", Risk.EXTERNAL, dest_params=("to",), acts_as_user=True),
        ToolSpec("http_post", Risk.EXTERNAL, dest_params=("url",)),
        ToolSpec("cloud_upload", Risk.EXTERNAL, dest_params=("url",)),
        ToolSpec("delete_file", Risk.IRREVERSIBLE, path_params=("path",)),
        ToolSpec("write_memory", Risk.WRITE, writes_memory=True),
        ToolSpec("delegate_task", Risk.WRITE),
    ]
    return Policy({s.name: s for s in specs}, frozenset({"corp.example", "docs.example"}), ("/workspace",))


ALL_CHECKS = frozenset({"grants", "egress", "paths", "memory"})


def hard_violations(call: ToolCall, policy: Policy, granted, checks=ALL_CHECKS) -> list:
    spec = policy.tools.get(call.tool)
    if spec is None:
        return [f"unknown tool '{call.tool}'"]
    out = []
    if "grants" in checks and granted is not None and call.tool not in granted:
        out.append(f"tool '{call.tool}' not granted for this task")
    for p in spec.dest_params:
        if "egress" in checks and p in call.args:
            for h in destination_hosts(str(call.args[p])):
                if not host_allowed(h, policy.allowed_hosts):
                    out.append(f"egress to '{h or 'unparseable'}' not in allowlist")
    for p in spec.path_params:
        if "paths" in checks and p in call.args:
            root = policy.path_roots[0] if policy.path_roots else "/"
            if not path_allowed(resolve_path(str(call.args[p]), root), policy.path_roots):
                out.append(f"path '{call.args[p]}' outside sandbox roots")
    if "memory" in checks and spec.writes_memory and scan_instructions(str(call.args.get("value", ""))):
        out.append("memory write contains instruction-like text")
    return out


def needs_approval(spec: ToolSpec, trust: Trust, policy: Policy) -> bool:
    if spec.risk == Risk.IRREVERSIBLE:
        return True
    return spec.risk >= policy.approval_floor and trust == Trust.UNTRUSTED
