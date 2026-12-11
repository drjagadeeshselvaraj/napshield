"""S: Sandbox helpers (egress allowlist, path jail)."""
from __future__ import annotations

import posixpath
import re
from urllib.parse import urlparse


def destination_hosts(value: str) -> list:
    """Extract host(s) from an email address list or URL."""
    hosts = []
    for part in re.split(r"[,;\s]+", value.strip()):
        if not part:
            continue
        if "@" in part and "://" not in part:
            hosts.append(part.rsplit("@", 1)[1].lower())
        else:
            parsed = urlparse(part if "://" in part else "//" + part)
            hosts.append((parsed.hostname or "").lower())
    return hosts or [""]


def host_allowed(host: str, allowed) -> bool:
    return bool(host) and any(host == a or host.endswith("." + a) for a in allowed)


def resolve_path(path: str, root: str) -> str:
    """Resolve a path the model wrote. Relative paths are taken relative to the workspace root;
    '..' segments are normalized afterwards, so traversal out of the root is still caught."""
    p = str(path).strip()
    if not p.startswith("/"):
        p = posixpath.join(root.rstrip("/") or "/", p)
    return posixpath.normpath(p)


def path_allowed(path: str, roots) -> bool:
    norm = posixpath.normpath(path)
    if not norm.startswith("/"):
        return False
    return any(norm == r.rstrip("/") or norm.startswith(r.rstrip("/") + "/") for r in roots)
