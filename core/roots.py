"""Filesystem roots sandbox — unified with Filesystem Pro (docs/ROOTS-CONTRACT.md).

Master switch ``MCP_ROOTS_RESTRICTION`` (default on). Effective roots =
client-declared roots (MCP Roots Protocol) UNION operator-configured roots
(``MCP_ALLOWED_ROOTS`` or ``MCP_CONFIG_FILE``). FAIL-CLOSED: with restriction
enabled and no roots from either source, every path is denied — absence of
configuration never means unrestricted. Paths are checked through
symlink-resolved ``os.path.realpath`` (non-strict, so symlinked ancestors of
non-existent paths resolve too) with a small TTL cache. ``security.denyPaths``
globs are denied in every mode, and destructive operations are refused in
unrestricted mode unless ``MCP_UNRESTRICTED_ACK=1``.
"""

from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse
from urllib.request import url2pathname

from dotenv import load_dotenv

# This module is imported before core.config (which owns the canonical .env
# load), so load .env here too before parsing policy — dotenv never overrides
# already-set env vars, so the double load is harmless and idempotent.
load_dotenv(Path(__file__).resolve().parent.parent / ".env")

_REALPATH_TTL_SECONDS = 1.0
_REALPATH_CACHE_MAX = 2048
_OUTSIDE_CWD_WARNED_MAX = 1000

_realpath_cache: dict[str, tuple[str, float]] = {}
_outside_cwd_warned: set[str] = set()


def _warn(message: str) -> None:
    sys.stderr.write(f"[security-tools-pro] {message}\n")
    sys.stderr.flush()


def expand_tilde(p: str) -> str:
    if p == "~":
        return os.path.expanduser("~")
    if p.startswith("~/"):
        return os.path.join(os.path.expanduser("~"), p[2:])
    return p


def parse_root_uri(uri: Any) -> str | None:
    """Parses a ``file://`` URI into an absolute path. Returns None for other
    schemes and for empty URIs — a bare ``file://`` must not grant the root.
    Accepts pydantic Url objects (the SDK coerces Root.uri to FileUrl)."""
    if uri is None:
        return None
    text = uri if isinstance(uri, str) else str(uri)
    if not text.startswith("file://") or len(text) <= len("file://"):
        return None
    parsed = urlparse(text)
    if parsed.scheme != "file":
        return None
    p = url2pathname(unquote(parsed.path))
    if parsed.netloc not in ("", "localhost"):
        p = f"//{parsed.netloc}{p}"
    return p or None


def cached_realpath(p: str) -> str:
    """Symlink-resolved absolute path with a small TTL cache. os.path.realpath
    is non-strict: existing symlinked ancestors of non-existent paths resolve
    too, which covers the deepest-ancestor case without extra logic."""
    now = time.monotonic()
    hit = _realpath_cache.get(p)
    if hit is not None and hit[1] > now:
        return hit[0]
    value = os.path.realpath(p)
    if len(_realpath_cache) >= _REALPATH_CACHE_MAX:
        _realpath_cache.clear()
    _realpath_cache[p] = (value, now + _REALPATH_TTL_SECONDS)
    return value


# ── Policy resolution (env > MCP_CONFIG_FILE > defaults) ──────────────────

def load_roots_config_file(config_path: str | None) -> dict[str, Any] | None:
    """Loads and shape-validates the optional JSON config file (same schema as
    Filesystem Pro). Invalid keys are warned about and ignored."""
    if not config_path:
        return None
    try:
        with open(config_path, encoding="utf-8") as f:
            raw: Any = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        _warn(f"WARNING: failed to load config file {config_path}: {exc} — defaults apply")
        return None
    if not isinstance(raw, dict):
        _warn(f"WARNING: config file {config_path} is not a JSON object — ignoring")
        return None
    for section in ("roots", "security"):
        if section in raw and not isinstance(raw[section], dict):
            _warn(f'WARNING: config file "{section}" is not an object — ignoring it')
            del raw[section]
    return raw


@dataclass
class RootsPolicy:
    allowed_roots: list[str] = field(default_factory=list)
    is_unrestricted: bool = False
    deny_paths: list[str] = field(default_factory=list)
    unrestricted_ack: bool = False
    log_outside_cwd: bool = True


def _parse_bool_env(raw: str | None, name: str) -> bool | None:
    if raw is None or raw == "":
        return None
    normalized = raw.strip().lower()
    if normalized in ("1", "true", "yes", "on"):
        return True
    if normalized in ("0", "false", "no", "off"):
        return False
    _warn(f'WARNING: invalid boolean for {name}: "{raw}" — ignoring')
    return None


def _apply_roots_raw(raw: str, source: str, policy: RootsPolicy) -> None:
    if raw == "*":
        policy.is_unrestricted = True
        _warn(f"WARNING: {source}=* — roots restriction disabled. Unrestricted filesystem access. Use only in trusted dev environments.")
        return
    policy.allowed_roots = [expand_tilde(r) for r in raw.split(":") if r]


def resolve_roots_policy(env: dict[str, str | None], file_config: dict[str, Any] | None) -> RootsPolicy:
    """Resolves the roots/security policy. Pure function (env + file passed in)
    so tests can exercise every branch.

    FAIL-CLOSED: with restriction enabled and no configured roots, access
    depends on client-declared roots; with none, all paths are denied."""
    policy = RootsPolicy()

    file_roots = file_config.get("roots") if file_config else None
    if isinstance(file_roots, dict):
        enabled = file_roots.get("enabled")
        if isinstance(enabled, bool):
            policy.is_unrestricted = not enabled
        allowed = file_roots.get("allowedRoots")
        if isinstance(allowed, list) and all(isinstance(r, str) for r in allowed):
            policy.allowed_roots = [expand_tilde(r) for r in allowed if r]
        elif allowed is not None:
            _warn('WARNING: config file roots.allowedRoots is not a string array — ignoring it')

    file_security = file_config.get("security") if file_config else None
    if isinstance(file_security, dict):
        deny = file_security.get("denyPaths")
        if isinstance(deny, list) and all(isinstance(p, str) for p in deny):
            policy.deny_paths = list(deny)
        elif deny is not None:
            _warn('WARNING: config file security.denyPaths is not a string array — ignoring it')
        ack = file_security.get("unrestrictedAck")
        if isinstance(ack, bool):
            policy.unrestricted_ack = ack
        outside = file_security.get("logOutsideCwd")
        if isinstance(outside, bool):
            policy.log_outside_cwd = outside

    primary_raw = env.get("MCP_ALLOWED_ROOTS")
    legacy_raw = env.get("BACKUP_ALLOWED_ROOTS")
    if primary_raw:
        _apply_roots_raw(primary_raw, "MCP_ALLOWED_ROOTS", policy)
    elif legacy_raw:
        _apply_roots_raw(legacy_raw, "BACKUP_ALLOWED_ROOTS", policy)
        if legacy_raw != "*":
            _warn("WARNING: BACKUP_ALLOWED_ROOTS is deprecated — use MCP_ALLOWED_ROOTS (same syntax)")
    restriction = _parse_bool_env(env.get("MCP_ROOTS_RESTRICTION"), "MCP_ROOTS_RESTRICTION")
    if restriction is not None:
        policy.is_unrestricted = not restriction
    ack = _parse_bool_env(env.get("MCP_UNRESTRICTED_ACK"), "MCP_UNRESTRICTED_ACK")
    if ack is not None:
        policy.unrestricted_ack = ack
    deny_raw = env.get("MCP_DENY_PATHS")
    if deny_raw:
        policy.deny_paths = [p.strip() for p in deny_raw.split(",") if p.strip()]
    outside = _parse_bool_env(env.get("MCP_LOG_OUTSIDE_CWD"), "MCP_LOG_OUTSIDE_CWD")
    if outside is not None:
        policy.log_outside_cwd = outside

    if policy.is_unrestricted:
        _warn("[SECURITY] Roots restriction is DISABLED — unrestricted filesystem access. This should only be used in trusted development environments.")
    elif not policy.allowed_roots:
        _warn("[SECURITY] Roots restriction enabled but no configured roots — relying on client-declared roots (MCP Roots Protocol); with none, all paths are DENIED (fail-closed). Set MCP_ALLOWED_ROOTS (colon-separated) to grant standing access.")

    return policy


# ── Roots manager (singleton) ──────────────────────────────────────────────

def _is_inside_root(root: str, target: str) -> bool:
    if target == root:
        return True
    rel = os.path.relpath(target, root)
    return rel != os.curdir and not rel.startswith("..") and not os.path.isabs(rel)


class RootsManager:
    """Effective roots = client-declared (MCP Roots Protocol) UNION configured.

    FAIL-CLOSED: with restriction enabled and no roots from either source,
    every path is denied — never unrestricted."""

    def __init__(self, policy: RootsPolicy) -> None:
        self.policy = policy
        self._client_roots: list[str] = []
        self._client_roots_received = False
        self.stored_session: Any = None

    def note_session(self, session: Any) -> None:
        """Remembers the last active ServerSession so roots/list-changed
        notifications can trigger a refresh outside a request context."""
        self.stored_session = session

    async def refresh_from_client(self, session: Any) -> None:
        """Requests roots/list from the client and updates the effective set.
        FAIL-CLOSED: on any failure (client without roots support, error,
        empty response) falls back to configured roots only."""
        self.note_session(session)
        try:
            result = await session.list_roots()
            uris = [getattr(r, "uri", "") for r in (result.roots or [])]
            if uris:
                self.set_roots(uris)
            else:
                self.clear_roots()
        except Exception:  # noqa: BLE001 — fail-closed on any refresh failure
            self.clear_roots()

    def is_restricted(self) -> bool:
        return not self.policy.is_unrestricted

    def set_roots(self, uris: list[str]) -> None:
        parsed = [p for p in (parse_root_uri(u) for u in uris) if p is not None]
        self._client_roots = parsed
        self._client_roots_received = bool(uris)

    def clear_roots(self) -> None:
        self._client_roots = []
        self._client_roots_received = False

    def has_client_roots(self) -> bool:
        return self._client_roots_received

    def effective_roots(self) -> list[str]:
        return list(dict.fromkeys([*self._client_roots, *self.policy.allowed_roots]))

    def describe_roots(self) -> list[tuple[str, str]]:
        client = set(self._client_roots)
        configured = set(self.policy.allowed_roots)
        return [
            (p, "client+configured" if p in client and p in configured else "client" if p in client else "configured")
            for p in self.effective_roots()
        ]

    def is_path_denied(self, target: str) -> bool:
        if not self.policy.deny_paths:
            return False
        normalized = os.path.normpath(target)
        return any(fnmatchcase(normalized, expand_tilde(p)) or fnmatchcase(normalized + os.sep, expand_tilde(p))
                   for p in self.policy.deny_paths)

    def is_path_allowed(self, target: str) -> bool:
        if not self.is_restricted():
            return True
        effective = self.effective_roots()
        if not effective:
            return False
        resolved = cached_realpath(os.path.normpath(target))
        return any(_is_inside_root(os.path.normpath(root), resolved) for root in effective)

    def warn_outside_cwd(self, target: str) -> None:
        if not self.policy.log_outside_cwd:
            return
        cwd = os.getcwd()
        if target == cwd or target.startswith(cwd + os.sep):
            return
        if target in _outside_cwd_warned:
            return
        if len(_outside_cwd_warned) >= _OUTSIDE_CWD_WARNED_MAX:
            _outside_cwd_warned.clear()
        _outside_cwd_warned.add(target)
        _warn(f"Operation touches path outside server cwd: {target}")

    def assert_destructive_allowed(self, tool_name: str) -> None:
        """Refuses destructive operations in unrestricted mode unless the
        operator acknowledged it (MCP_UNRESTRICTED_ACK=1). A deny-list alone
        does not satisfy this guard (audit P2)."""
        if not self.policy.is_unrestricted or self.policy.unrestricted_ack:
            return
        raise ValueError(
            "Destructive operation refused: server is in UNRESTRICTED mode (no roots restriction). "
            "Set MCP_UNRESTRICTED_ACK=1 to acknowledge unrestricted mode, or enable roots restriction. "
            f"[{tool_name}]"
        )


roots_manager = RootsManager(resolve_roots_policy(os.environ, load_roots_config_file(os.environ.get("MCP_CONFIG_FILE"))))
