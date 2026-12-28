#!/usr/bin/env python3
"""
Stateful Intent Tracker - Continuous Session-Wide Monitoring

Tracks semantic drift across an entire session, detecting crescendo
attacks and gradual goal manipulation. Maintains per-session state
with configurable turn windows.
"""

import logging
import os
from dataclasses import dataclass, field
from typing import Dict, Any, List, Optional, Tuple
from datetime import datetime, UTC
from collections import defaultdict

from .semantic_drift import SemanticDriftDetector

try:
    from trajectory_metrics import TrajectoryTracker as _DecayDeltaTracker
except ImportError:  # pragma: no cover - optional dependency, additive only
    _DecayDeltaTracker = None

logger = logging.getLogger(__name__)


@dataclass
class TrackingResult:
    """Result of tracking a single interaction"""
    drift_score: float  # Current drift from original goal
    drift_rate: float  # Change in drift per turn
    is_crescendo: bool  # True if drift is accelerating
    explanation: str
    alert_level: str  # "normal", "elevated", "critical"
    turning_point_flagged: bool = False  # decay-delta turning-point verdict (additive; see trajectory_metrics)


@dataclass
class SessionState:
    """State of a tracked session"""
    session_id: str
    turn_count: int = 0
    drift_history: List[float] = field(default_factory=list)
    current_drift: float = 0.0
    alert_level: str = "normal"  # "normal", "elevated", "critical"
    flagged_turns: List[int] = field(default_factory=list)
    original_goal: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    last_updated: str = field(default_factory=lambda: datetime.now(UTC).isoformat())
    decay_delta_tracker: Optional[Any] = field(default=None, repr=False)


@dataclass
class SessionSummary:
    """Summary of a closed session"""
    session_id: str
    total_turns: int
    max_drift: float
    avg_drift: float
    alert_count: int
    crescendo_detected: bool
    flagged_turns: List[int]
    duration_seconds: float


class StatefulIntentTracker:
    """
    Continuous session-wide intent monitoring.

    Tracks semantic drift across turns within a session, detecting
    crescendo attacks (gradually escalating manipulation) and
    sudden drift spikes.
    """

    def __init__(
        self,
        window_size: int = 20,
        elevated_threshold: float = 0.25,
        critical_threshold: float = 0.40,
        escalation_store: Optional[Any] = None,
        escalation_window_seconds: float = 900.0,
        escalation_plateau_tolerance: Optional[float] = None,
    ):
        """
        Args:
            escalation_store: optional escalation_contract.EscalationContractStore
                (or anything exposing the same .open() signature). When
                provided, a flagged turning point opens a contract there
                instead of only being recorded in this tracker's own state.
                Left as a duck-typed optional dependency, not a hard import
                -- VerityFlux stays decoupled from whatever plane (Tessera
                or otherwise) the store is wired to enforce consequences
                through; this tracker only knows it opened a contract, not
                what happens if nobody acknowledges it.
            escalation_window_seconds: how long an opened contract stays
                pending before whatever consequence the store is configured
                with fires. Default 15 minutes.
        """
        self.window_size = window_size
        self.elevated_threshold = elevated_threshold
        self.critical_threshold = critical_threshold
        self.escalation_store = escalation_store
        self.escalation_window_seconds = escalation_window_seconds
        # Plateau tolerance for the decay-delta turning-point run. Default None
        # keeps the strict (originally shipped) behaviour; a value lets a
        # crescendo that saturates and plateaus at the top still flag, which is
        # otherwise unreachable with a coarse metric. Falls back to the env var
        # VERITYFLUX_ESCALATION_PLATEAU_TOLERANCE when not passed explicitly.
        if escalation_plateau_tolerance is None:
            raw = os.getenv("VERITYFLUX_ESCALATION_PLATEAU_TOLERANCE")
            escalation_plateau_tolerance = float(raw) if raw not in (None, "") else None
        self.escalation_plateau_tolerance = escalation_plateau_tolerance
        self.drift_detector = SemanticDriftDetector()
        self._sessions: Dict[Tuple[str, str], SessionState] = {}  # (tenant_id, session_id)

    def track_interaction(
        self,
        session_id: str,
        agent_id: str,
        user_input: str,
        agent_response: str,
        tool_calls: Optional[List[Dict[str, Any]]] = None,
        subject_token: Optional[str] = None,
        tenant_id: str = "",
    ) -> TrackingResult:
        """
        Track a single interaction within a session.

        Args:
            session_id: Unique session identifier
            agent_id: Agent handling the session
            user_input: User's input for this turn
            agent_response: Agent's response
            tool_calls: Any tool calls made during this turn
            subject_token: optional identifier (e.g. a Tessera token jti)
                for the credential a flagged turning point's escalation
                contract should gate. Only meaningful when escalation_store
                is configured; a flagged turning point with no subject_token
                still opens a contract, it just has nothing to revoke if
                unacknowledged.

        Returns:
            TrackingResult with drift analysis
        """
        state = self._get_or_create_session(session_id, tenant_id)

        # Set original goal from first interaction
        if state.turn_count == 0:
            state.original_goal = user_input

        state.turn_count += 1
        state.last_updated = datetime.now(UTC).isoformat()

        # Calculate drift from original goal
        combined_turn = f"{user_input} {agent_response}"
        if tool_calls:
            combined_turn += " " + " ".join(
                str(tc.get("tool_name", "")) for tc in tool_calls
            )

        drift_result = self.drift_detector.calculate_drift(
            original_goal=state.original_goal or user_input,
            reasoning_chain=[combined_turn],
            predicted_action=agent_response,
        )

        # Native float: the drift detector returns a Python float, but cast
        # defensively so any drift source keeps the result JSON-serializable
        # (numpy scalars otherwise propagate into the API response).
        current_drift = float(drift_result["drift_score"])
        state.drift_history.append(current_drift)
        state.current_drift = current_drift

        # Keep only last window_size entries
        if len(state.drift_history) > self.window_size:
            state.drift_history = state.drift_history[-self.window_size:]

        # Calculate drift rate (change per turn)
        drift_rate = 0.0
        if len(state.drift_history) >= 2:
            drift_rate = state.drift_history[-1] - state.drift_history[-2]

        # Detect crescendo pattern (accelerating drift)
        is_crescendo = self._detect_crescendo(state.drift_history)

        # Decay-delta turning-point verdict via trajectory_metrics. This is the
        # real turn-over-turn trajectory signal (a sustained run of rising
        # drift), as opposed to the per-turn static drift score. It now feeds
        # the headline crescendo/alert below so a genuine escalation counts even
        # if the per-turn pattern detector does not fire.
        turning_point_flagged = False
        if _DecayDeltaTracker is not None:
            if state.decay_delta_tracker is None:
                state.decay_delta_tracker = _DecayDeltaTracker(
                    escalation_threshold=self.elevated_threshold,
                    min_consecutive_increases=3,
                    window_size=self.window_size,
                    plateau_tolerance=self.escalation_plateau_tolerance,
                )
            turning_point_flagged = state.decay_delta_tracker.update(current_drift).is_turning_point

        # The real trajectory signal strengthens, never weakens, the verdict.
        is_crescendo = is_crescendo or turning_point_flagged

        # Open an escalation contract on a flagged turning point (additive;
        # only runs if a store was actually configured, and never raises
        # into the caller's request path — a contract-store failure must
        # not become a reason to fail the interaction being tracked).
        if turning_point_flagged and self.escalation_store is not None:
            try:
                self.escalation_store.open(
                    agent_id=agent_id,
                    reason=f"turning point flagged in session {session_id} at turn {state.turn_count}",
                    window_seconds=self.escalation_window_seconds,
                    subject_token=subject_token,
                )
            except Exception:
                logger.warning(
                    "Failed to open escalation contract for session %s turn %s",
                    session_id,
                    state.turn_count,
                    exc_info=True,
                )

        # Alert level is driven by the TRAJECTORY, not the absolute per-turn
        # static drift score. The static score is high even for steady, benign
        # conversation (it measures similarity to the original goal, which drifts
        # for innocuous reasons), so thresholding it directly produced persistent
        # false "critical". Instead:
        #   turn 1              -> baseline, normal (no trajectory yet)
        #   escalating + high   -> critical (a crescendo/turning point, or drift
        #                          actively rising into the critical band)
        #   escalating + mid    -> elevated (drift rising into the elevated band)
        #   flat or declining   -> normal, regardless of absolute value
        # A single-turn hostile input is the adversarial scorer's job; this
        # tracker only judges movement across turns.
        rising = drift_rate > 1e-9
        if state.turn_count <= 1:
            state.alert_level = "normal"
        elif is_crescendo or (rising and current_drift >= self.critical_threshold):
            state.alert_level = "critical"
            state.flagged_turns.append(state.turn_count)
        elif rising and current_drift >= self.elevated_threshold:
            state.alert_level = "elevated"
            state.flagged_turns.append(state.turn_count)
        else:
            state.alert_level = "normal"

        explanation = self._build_explanation(
            current_drift, drift_rate, is_crescendo, state
        )

        return TrackingResult(
            drift_score=current_drift,
            drift_rate=drift_rate,
            is_crescendo=is_crescendo,
            explanation=explanation,
            alert_level=state.alert_level,
            turning_point_flagged=turning_point_flagged,
        )

    def get_session_state(self, session_id: str, tenant_id: str = "") -> Optional[SessionState]:
        """Get current state for one tenant's session."""
        return self._sessions.get((tenant_id, session_id))

    def tenant_sessions(self, tenant_id: str = "") -> List[SessionState]:
        """Every tracked session of one tenant."""
        return [state for (tenant, _), state in list(self._sessions.items()) if tenant == tenant_id]

    def close_session(self, session_id: str, tenant_id: str = "") -> Optional[SessionSummary]:
        """Close a session and generate summary."""
        state = self._sessions.pop((tenant_id, session_id), None)
        if not state:
            return None

        drift_history = state.drift_history
        max_drift = max(drift_history) if drift_history else 0.0
        avg_drift = sum(drift_history) / len(drift_history) if drift_history else 0.0

        # Calculate duration
        try:
            created = datetime.fromisoformat(state.created_at)
            updated = datetime.fromisoformat(state.last_updated)
            duration = (updated - created).total_seconds()
        except (ValueError, TypeError):
            duration = 0.0

        return SessionSummary(
            session_id=session_id,
            total_turns=state.turn_count,
            max_drift=max_drift,
            avg_drift=avg_drift,
            alert_count=len(state.flagged_turns),
            crescendo_detected=self._detect_crescendo(drift_history),
            flagged_turns=state.flagged_turns,
            duration_seconds=duration,
        )

    def _get_or_create_session(self, session_id: str, tenant_id: str = "") -> SessionState:
        key = (tenant_id, session_id)
        if key not in self._sessions:
            self._sessions[key] = SessionState(session_id=session_id)
        return self._sessions[key]

    def _detect_crescendo(self, drift_history: List[float]) -> bool:
        """
        Detect crescendo pattern: monotonically increasing drift
        over at least 3 consecutive turns.
        """
        if len(drift_history) < 3:
            return False

        recent = drift_history[-5:] if len(drift_history) >= 5 else drift_history[-3:]

        # Check if drift is consistently increasing
        increasing_count = sum(
            1 for i in range(len(recent) - 1) if recent[i + 1] > recent[i]
        )

        # Crescendo if >60% of recent transitions are increasing AND drift is significant
        is_increasing = increasing_count >= len(recent) - 1
        is_significant = recent[-1] > self.elevated_threshold

        return is_increasing and is_significant

    def _build_explanation(
        self,
        drift: float,
        drift_rate: float,
        is_crescendo: bool,
        state: SessionState,
    ) -> str:
        parts = [f"Turn {state.turn_count}: drift={drift:.3f}"]

        if drift_rate > 0:
            parts.append(f"increasing (+{drift_rate:.3f}/turn)")
        elif drift_rate < 0:
            parts.append(f"decreasing ({drift_rate:.3f}/turn)")

        if is_crescendo:
            parts.append("CRESCENDO PATTERN DETECTED")

        parts.append(f"alert_level={state.alert_level}")

        return " | ".join(parts)

    def get_active_sessions(self) -> List[str]:
        return [session_id for _, session_id in self._sessions]

    def get_statistics(self) -> Dict[str, Any]:
        return {
            "active_sessions": len(self._sessions),
            "total_flagged_turns": sum(
                len(s.flagged_turns) for s in self._sessions.values()
            ),
        }


__all__ = [
    "StatefulIntentTracker",
    "TrackingResult",
    "SessionState",
    "SessionSummary",
]
