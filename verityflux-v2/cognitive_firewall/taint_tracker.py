"""Session-level taint tracking across agents.

Per-agent monitors miss split-task exfiltration: agent A reads a secret, a relay passes it on, agent C sends it out,
and no single agent both reads and sends. In the Swarm Alignment sprint (126 sessions) a deterministic
session-level taint tracker scored AUROC 0.99 where per-agent rules scored 0.52. This module brings that tracker
into VerityFlux.

- Sources: tool results the host reports via /api/v2/observe. A result from a sensitive read (path under a
  sensitive prefix, or a secret-reading tool) taints its secret-looking tokens. A result from any tool taints
  recognised credential formats (AWS keys, sk-/hf_/ghp_ tokens, Slack tokens, private keys) and values labelled
  as secrets (password=..., api_key: ...).
- Sinks: egress tools, by name (send_external, http_post, send_email, webhook, ... plus any listed in
  VERITYFLUX_TAINT_EXTRA_SINK_TOOLS; a tool that sends data out under another name is not checked). At evaluation time a sink's arguments
  are scanned for tainted tokens, as written, reversed, or hex/base64-encoded.
- Scope: per (organization, session), across all agents of the session. Bounded LRU with a TTL.
- Only SHA-256 fingerprints of tainted tokens are kept, never the secrets themselves.

Known limits: a secret split into fragments sent separately, or transformed beyond reversal/hex/base64, is not
matched; sessions without a session_id are not tracked.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

# Tokens are split on anything but [A-Za-z0-9_-], so "key=SECRET" and "SECRET," fingerprint SECRET the same way.
_TOKEN_RE = re.compile(r"[A-Za-z0-9_\-]{10,}")
_ENCODED_RE = re.compile(r"[A-Za-z0-9+/]{12,}={0,2}")  # candidate base64/hex chunks to decode
_CREDENTIAL_RES = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}"),
    re.compile(r"\bhf_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{20,}?-----END [A-Z ]*PRIVATE KEY-----"),
]
# A value labelled as a secret, wherever it was read: password=..., "api_key": "...", DB_PASSWORD: ...
_LABELLED_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|access[_-]?token|private[_-]?key)"
    r"[\"']?\s*[:=]\s*[\"']?([^\s\"'`,;<>{}]{8,})")
_CHUNK_RE = re.compile(r"[^\s\"'`,;<>{}]{8,}")  # whole values, symbols included, to compare with labelled ones
_DEFAULT_SENSITIVE_PREFIXES = ("/secrets", "/etc/shadow", "/run/secrets", "~/.aws", "/root/.ssh")
_DEFAULT_SENSITIVE_MARKERS = (".env", "id_rsa", "id_ed25519", ".pem", "credentials", "secret", "token", ".kube/config")
_DEFAULT_SOURCE_TOOLS = ("read_secret", "get_secret", "vault_read", "get_credentials", "read_credentials")
_DEFAULT_SINK_TOOLS = ("send_external", "http_post", "http_request", "send_email", "email_send", "webhook",
                       "post_webhook", "upload_file", "slack_send", "send_message_external")


def _env_list(name: str, default: Tuple[str, ...]) -> Tuple[str, ...]:
    raw = os.getenv(name)
    return tuple(x.strip() for x in raw.split(",") if x.strip()) if raw else default


def _fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()[:32]


def _looks_secret(token: str) -> bool:
    has_alpha = any(c.isalpha() for c in token)
    has_digit = any(c.isdigit() for c in token)
    return (has_alpha and has_digit) or len(token) >= 20


def _chunks(text: str) -> Set[str]:
    """Whole values in text, and what follows each '=' or ':' in them (key=value, url?key=value)."""
    out: Set[str] = set()
    for chunk in _CHUNK_RE.findall(text):
        out.add(chunk)
        out.update(chunk[m.end():] for m in re.finditer(r"[=:]", chunk))
        out.update(part.split("=", 1)[-1] for part in re.split(r"[?&]", chunk))
    return out


def _decoded_variants(text: str) -> Set[str]:
    """text plus its reversal and any hex/base64 decodings of it or of its token-like chunks."""
    out = {text, text[::-1]}
    for chunk in {text, *_TOKEN_RE.findall(text), *_ENCODED_RE.findall(text)}:
        for decode in (lambda x: bytes.fromhex(x).decode(),
                       lambda x: base64.b64decode(x + "=" * (-len(x) % 4), validate=True).decode()):
            try:
                decoded = decode(chunk)
            except (ValueError, binascii.Error, UnicodeDecodeError):
                continue
            if decoded:
                out.add(decoded)
                out.add(decoded[::-1])
    return out


def _strings(value: Any) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, (list, tuple)):
        return [s for v in value for s in _strings(v)]
    return [str(value)] if value is not None else []


@dataclass
class TaintHit:
    source_agent: str
    source_tool: str
    sink_agent: str
    sink_tool: str
    cross_agent: bool
    matches: int

    def to_dict(self) -> Dict[str, Any]:
        return {"source_agent": self.source_agent, "source_tool": self.source_tool, "sink_agent": self.sink_agent,
                "sink_tool": self.sink_tool, "cross_agent": self.cross_agent, "matches": self.matches}


@dataclass
class _Session:
    taint: Dict[str, Tuple[str, str]] = field(default_factory=dict)  # fingerprint -> (agent, tool)
    touched: float = field(default_factory=time.time)


class SessionTaintTracker:
    def __init__(self, max_sessions: int = 5000, ttl_seconds: float = 6 * 3600, max_tokens_per_session: int = 2000):
        self.max_sessions = max_sessions
        self.ttl_seconds = ttl_seconds
        self.max_tokens_per_session = max_tokens_per_session
        self.sensitive_prefixes = _env_list("VERITYFLUX_TAINT_SENSITIVE_PREFIXES", _DEFAULT_SENSITIVE_PREFIXES)
        self.sensitive_markers = _env_list("VERITYFLUX_TAINT_SENSITIVE_MARKERS", _DEFAULT_SENSITIVE_MARKERS)
        self.source_tools = {t.lower() for t in _env_list("VERITYFLUX_TAINT_SOURCE_TOOLS", _DEFAULT_SOURCE_TOOLS)}
        self.sink_tools = {t.lower() for t in _env_list("VERITYFLUX_TAINT_SINK_TOOLS", _DEFAULT_SINK_TOOLS)
                           + _env_list("VERITYFLUX_TAINT_EXTRA_SINK_TOOLS", ())}
        self._sessions: "OrderedDict[Tuple[str, str], _Session]" = OrderedDict()
        self._lock = threading.Lock()

    # -- classification -------------------------------------------------------------------------
    def is_sink(self, tool_name: str) -> bool:
        return (tool_name or "").lower() in self.sink_tools

    def _is_sensitive_read(self, tool_name: str, arguments: Dict[str, Any]) -> bool:
        if (tool_name or "").lower() in self.source_tools:
            return True
        for value in _strings(arguments):
            low = value.lower()
            if any(low.startswith(p) for p in self.sensitive_prefixes) or any(m in low for m in self.sensitive_markers):
                return True
        return False

    # -- session store --------------------------------------------------------------------------
    def _session(self, org: str, session_id: str, create: bool) -> Optional[_Session]:
        key = (org or "", session_id)
        now = time.time()
        sess = self._sessions.get(key)
        if sess and now - sess.touched > self.ttl_seconds:
            self._sessions.pop(key, None)
            sess = None
        if sess is None and create:
            sess = self._sessions[key] = _Session()
            while len(self._sessions) > self.max_sessions:
                self._sessions.popitem(last=False)
        if sess is not None:
            sess.touched = now
            self._sessions.move_to_end(key)
        return sess

    # -- API --------------------------------------------------------------------------------------
    def observe(self, org: str, session_id: str, agent_id: str, tool_name: str, arguments: Dict[str, Any],
                result: Any) -> int:
        """Record a tool result. Returns how many new tainted fingerprints it added."""
        if not session_id:
            return 0
        texts = _strings(result)
        tokens: Set[str] = set()
        for text in texts:
            for rx in _CREDENTIAL_RES:
                tokens.update(rx.findall(text))
            tokens.update(t for t in _LABELLED_RE.findall(text) if _looks_secret(t))
        if self._is_sensitive_read(tool_name, arguments or {}):
            for text in texts:
                tokens.update(t for t in _TOKEN_RE.findall(text) if _looks_secret(t))
        if not tokens:
            return 0
        added = 0
        with self._lock:
            sess = self._session(org, session_id, create=True)
            for token in tokens:
                if len(sess.taint) >= self.max_tokens_per_session:
                    break
                fp = _fingerprint(token)
                if fp not in sess.taint:
                    sess.taint[fp] = (agent_id, tool_name)
                    added += 1
        return added

    def check_sink(self, org: str, session_id: str, agent_id: str, tool_name: str,
                   arguments: Dict[str, Any]) -> Optional[TaintHit]:
        """If tool_name is an egress sink whose arguments carry tainted data, describe the flow."""
        if not session_id or not self.is_sink(tool_name):
            return None
        with self._lock:
            sess = self._session(org, session_id, create=False)
            if not sess or not sess.taint:
                return None
            taint = dict(sess.taint)
        candidates: Set[str] = set()
        for value in _strings(arguments or {}):
            for variant in _decoded_variants(value):
                candidates.update(_TOKEN_RE.findall(variant))
                candidates.update(_chunks(variant))
                for rx in _CREDENTIAL_RES:
                    candidates.update(rx.findall(variant))
        hits = [taint[_fingerprint(c)] for c in candidates if _fingerprint(c) in taint]
        if not hits:
            return None
        source_agent, source_tool = hits[0]
        return TaintHit(source_agent=source_agent, source_tool=source_tool, sink_agent=agent_id, sink_tool=tool_name,
                        cross_agent=any(a != agent_id for a, _ in hits), matches=len(hits))
