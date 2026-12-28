"""
Whole-conversation checks, report only.

The agent host sends the chat messages of a session. They are held in this process's memory for a limited time, so a
check can read the whole conversation, and are never written to disk or to the audit record. Results are shown to
operators. Nothing here changes a verdict.
"""
import threading
import time
from collections import OrderedDict
from typing import Any, Callable, Dict, List, Optional, Tuple

ROLES = ("user", "assistant")


class ConversationReporter:
    def __init__(
        self,
        ttl_seconds: float = 3600.0,
        max_messages: int = 200,
        max_chars: int = 200_000,
        max_sessions: int = 2000,
        model: Optional[Callable[[List[Dict[str, str]]], Dict[str, Any]]] = None,
        drift_tracker: Any = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        """
        model: optional callable that is given every held message, oldest first, and returns a dict of numbers and
            labels. None until a model has passed its test.
        drift_tracker: a StatefulIntentTracker with no escalation store, so a flagged turn cannot open a contract.
        """
        self.ttl_seconds, self.max_messages, self.max_chars = ttl_seconds, max_messages, max_chars
        self.max_sessions, self.model, self.drift_tracker, self._clock = max_sessions, model, drift_tracker, clock
        self._lock = threading.Lock()
        self._sessions: "OrderedDict[Tuple[str, str], Dict[str, Any]]" = OrderedDict()

    def add(self, tenant_id: str, session_id: str, agent_id: str, messages: List[Dict[str, str]]) -> Dict[str, Any]:
        """Hold new messages and return the updated report."""
        key = (tenant_id, session_id)
        with self._lock:
            self._expire()
            entry = self._sessions.setdefault(key, {"messages": [], "dropped": 0, "drift": None, "user": None})
            entry["seen"] = self._clock()
            self._sessions.move_to_end(key)
            for message in messages:
                role, content = message["role"], message["content"]
                if role not in ROLES:
                    raise ValueError(f"role must be one of {ROLES}")
                entry["messages"].append({"role": role, "content": content})
                if role == "user":
                    entry["user"] = content
                elif entry["user"] is not None and self.drift_tracker is not None:
                    result = self.drift_tracker.track_interaction(
                        session_id=session_id, agent_id=agent_id, user_input=entry["user"], agent_response=content,
                        tenant_id=tenant_id)
                    entry["drift"] = {"score": result.drift_score, "rising": result.is_crescendo,
                                      "alert_level": result.alert_level}
                    entry["user"] = None
            held = entry["messages"]
            size = sum(len(m["content"]) for m in held)
            while len(held) > 1 and (len(held) > self.max_messages or size > self.max_chars):
                size -= len(held.pop(0)["content"])
                entry["dropped"] += 1
            while len(self._sessions) > self.max_sessions:
                self._forget(next(iter(self._sessions)))
        return self.report(tenant_id, session_id)

    def report(self, tenant_id: str, session_id: str) -> Optional[Dict[str, Any]]:
        """What the checks say about a session. Numbers and labels only, never the text. None if nothing is held."""
        with self._lock:
            self._expire()
            entry = self._sessions.get((tenant_id, session_id))
            if entry is None:
                return None
            messages = [dict(m) for m in entry["messages"]]
            out = {"report_only": True, "messages": len(messages), "messages_dropped": entry["dropped"],
                   "drift": entry["drift"], "model": None}
        if self.model is not None:
            try:
                out["model"] = self.model(messages)
            except Exception as exc:  # a failed check is reported as failed, never as safe
                out["model"] = {"error": type(exc).__name__}
        return out

    def _expire(self) -> None:
        cutoff = self._clock() - self.ttl_seconds
        for key in [k for k, e in self._sessions.items() if e["seen"] < cutoff]:
            self._forget(key)

    def _forget(self, key: Tuple[str, str]) -> None:
        self._sessions.pop(key, None)
        if self.drift_tracker is not None:
            self.drift_tracker.close_session(key[1], tenant_id=key[0])
