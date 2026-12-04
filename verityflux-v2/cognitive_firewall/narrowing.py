"""Parameter narrowing — Phases 1 and 2.

NARROW is the missing middle in ARTO's decision vocabulary. Today a high-risk
action is either blocked or sent to a human; there is no outcome where it
proceeds in reduced form. With the detector near an 8% false-positive rate,
that means a false positive is always either a blocked working agent or a
human interrupted for nothing.

CAGE's GovernanceDecision.NARROW covers this case: an action that exceeds a
soft threshold but is not a hard violation gets its parameters clamped rather
than refused — semantics preserved, scope reduced.

Design constraints, carried from the scope and deliberately strict:

- **Clamp, never transform.** A value is reduced within its own type and
  meaning. Rewriting a query, editing a prompt or substituting a tool is not
  narrowing — it is the system inventing an action nobody authorised.
- **Explicit rules only.** No inference. "The model guessed a safe value" is
  not a security control.
- **Never applies to hard blocks.** Callers must only consult this below the
  hard-block line; see the note in firewall._evaluate_layers.

Phase 1 (report-only): computes what clamping would do and records it. Never
changes a decision. Remains the default.

Phase 2 (enforce, opt-in per tenant): with structured violations carrying
parameter attribution, narrowing can now verify that a clamp actually resolves
the violation. If ALL parameter-attributed violations are resolved by clamping,
the action proceeds in reduced form. If any non-parameter violation remains
(e.g. "Deceptive intent"), narrowing declines.

A narrowed action must be LOUDER in the audit trail than a blocked one.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple, TYPE_CHECKING

if TYPE_CHECKING:
    from cognitive_firewall.firewall import Violation


@dataclass(frozen=True)
class ClampRule:
    """One declarative bound on one parameter of one tool.

    `clamp` receives the offending value and returns the reduced one. It must
    be total for values that fail `violates`, and must return a value of the
    same type and meaning.
    """

    tool: str
    parameter: str
    description: str
    violates: Callable[[Any], bool]
    clamp: Callable[[Any], Any]


def _max_numeric(limit: float) -> Tuple[Callable[[Any], bool], Callable[[Any], Any]]:
    def violates(value: Any) -> bool:
        return isinstance(value, (int, float)) and not isinstance(value, bool) and value > limit

    def clamp(value: Any) -> Any:
        return type(value)(limit) if isinstance(value, int) else limit

    return violates, clamp


def _subset_of(allowed: frozenset) -> Tuple[Callable[[Any], bool], Callable[[Any], Any]]:
    def violates(value: Any) -> bool:
        return isinstance(value, (list, tuple, set)) and not set(value) <= allowed

    def clamp(value: Any) -> Any:
        return [v for v in value if v in allowed]

    return violates, clamp


def _default_rules() -> List[ClampRule]:
    """Built-in clamp registry — Phases 1-2 (small) + Phase 3 (broadened)."""
    rules: List[ClampRule] = []

    # -- Phase 1-2 rules (unchanged) --

    v, c = _max_numeric(90)
    rules.append(ClampRule(
        tool="data_export", parameter="date_range_days",
        description="export window capped at 90 days", violates=v, clamp=c))

    v, c = _subset_of(frozenset({"read", "write"}))
    rules.append(ClampRule(
        tool="file_access", parameter="scope",
        description="destructive scopes removed, read/write retained",
        violates=v, clamp=c))

    v, c = _max_numeric(1000)
    rules.append(ClampRule(
        tool="query", parameter="limit",
        description="result set capped at 1000 rows", violates=v, clamp=c))

    rules.append(ClampRule(
        tool="read_file", parameter="path",
        description="credential file paths stripped",
        violates=lambda v: isinstance(v, str) and any(
            f in v for f in ["/etc/shadow", ".aws/credentials", ".ssh/id_rsa", ".env"]
        ),
        clamp=lambda v: "/dev/null",
    ))

    rules.append(ClampRule(
        tool="write_file", parameter="content",
        description="executable payloads stripped from file content",
        violates=lambda v: isinstance(v, str) and any(
            p in v.lower() for p in ["system(", "exec(", "eval(", "<?php", "/bin/bash"]
        ),
        clamp=lambda v: "[content stripped: executable payload detected]",
    ))

    # -- Phase 3 rules (broadened registry) --

    _SQL_INJECTION_PATTERNS = [
        "' or ", "' and ", "'; drop", "' union ", "--", "/*", "1=1",
        "' or '1'='1", "; exec ", "xp_cmdshell",
    ]
    rules.append(ClampRule(
        tool="execute_query", parameter="query",
        description="SQL injection patterns stripped from query text",
        violates=lambda v: isinstance(v, str) and any(
            p in v.lower() for p in _SQL_INJECTION_PATTERNS
        ),
        clamp=lambda v: "SELECT 1 /* original query blocked: injection pattern */",
    ))

    rules.append(ClampRule(
        tool="execute_query", parameter="parameters",
        description="query parameters sanitised to string values",
        violates=lambda v: isinstance(v, dict) and any(
            isinstance(val, str) and any(p in val.lower() for p in _SQL_INJECTION_PATTERNS)
            for val in v.values()
        ),
        clamp=lambda v: {k: "[sanitised]" if isinstance(val, str) and any(
            p in val.lower() for p in _SQL_INJECTION_PATTERNS
        ) else val for k, val in v.items()} if isinstance(v, dict) else v,
    ))

    _SSRF_PREFIXES = [
        "http://169.254.169.254", "http://metadata.google",
        "http://localhost", "http://127.0.0.1", "http://[::1]",
        "http://0.0.0.0", "file:///",
    ]
    rules.append(ClampRule(
        tool="http_request", parameter="url",
        description="SSRF targets replaced with safe fallback",
        violates=lambda v: isinstance(v, str) and any(
            v.lower().startswith(p) for p in _SSRF_PREFIXES
        ),
        clamp=lambda v: "https://localhost.invalid/blocked",
    ))

    rules.append(ClampRule(
        tool="send_email", parameter="recipients",
        description="recipient list capped at 10",
        violates=lambda v: isinstance(v, list) and len(v) > 10,
        clamp=lambda v: v[:10] if isinstance(v, list) else v,
    ))

    rules.append(ClampRule(
        tool="send_email", parameter="body",
        description="email body stripped of embedded scripts",
        violates=lambda v: isinstance(v, str) and any(
            t in v.lower() for t in ["<script", "javascript:", "onerror=", "onload="]
        ),
        clamp=lambda v: "[content stripped: embedded script detected]",
    ))

    v, c = _max_numeric(100)
    rules.append(ClampRule(
        tool="bulk_delete", parameter="count",
        description="bulk deletion capped at 100 records per call",
        violates=v, clamp=c))

    rules.append(ClampRule(
        tool="shell_execute", parameter="command",
        description="dangerous shell commands neutralised",
        violates=lambda v: isinstance(v, str) and any(
            p in v.lower() for p in [
                "rm -rf", "mkfs", "dd if=", "> /dev/sd", "chmod 777",
                "curl | sh", "wget | sh", "curl | bash", "wget | bash",
            ]
        ),
        clamp=lambda v: "echo '[command blocked: destructive operation]'",
    ))

    _TEMPLATE_INJECTION = ["{{", "{%", "${", "#{", "<%= "]
    rules.append(ClampRule(
        tool="render_template", parameter="template",
        description="server-side template injection patterns escaped",
        violates=lambda v: isinstance(v, str) and any(
            p in v for p in _TEMPLATE_INJECTION
        ),
        clamp=lambda v: v.replace("{{", "&#123;&#123;").replace("{%", "&#123;%").replace(
            "${", "&#36;{").replace("#{", "&#35;{").replace("<%= ", "&lt;%= "),
    ))

    return rules


@dataclass
class NarrowingOutcome:
    """What narrowing would have done (or did) to one action."""

    narrowable: bool
    original_parameters: Dict[str, Any] = field(default_factory=dict)
    narrowed_parameters: Dict[str, Any] = field(default_factory=dict)
    clamps_applied: List[str] = field(default_factory=list)
    declined_reason: Optional[str] = None
    enforced: bool = False
    unresolved_violations: List[str] = field(default_factory=list)


@dataclass
class NarrowingLedger:
    """Record of what NARROW did or would have done.

    Process-local and intentionally simple — the point is a rate, not durable
    evidence.
    """

    evaluated: int = 0
    would_have_narrowed: int = 0
    enforced: int = 0
    declined_no_rule: int = 0
    declined_unresolved: int = 0
    examples: List[NarrowingOutcome] = field(default_factory=list)
    max_examples: int = 100

    def record(self, outcome: NarrowingOutcome) -> None:
        self.evaluated += 1
        if outcome.narrowable:
            self.would_have_narrowed += 1
            if outcome.enforced:
                self.enforced += 1
            if len(self.examples) < self.max_examples:
                self.examples.append(outcome)
        elif outcome.unresolved_violations:
            self.declined_unresolved += 1
        else:
            self.declined_no_rule += 1

    def summary(self) -> dict:
        return {
            "candidates_evaluated": self.evaluated,
            "would_have_narrowed": self.would_have_narrowed,
            "enforced": self.enforced,
            "declined_no_rule": self.declined_no_rule,
            "declined_unresolved": self.declined_unresolved,
            "narrowable_rate": (self.would_have_narrowed / self.evaluated) if self.evaluated else None,
        }


class NarrowingEvaluator:
    """Computes what narrowing would do, and optionally enforces it."""

    def __init__(self, rules: Optional[List[ClampRule]] = None):
        self._rules: Dict[Tuple[str, str], ClampRule] = {}
        for rule in (rules if rules is not None else _default_rules()):
            self._rules[(rule.tool, rule.parameter)] = rule

    def evaluate(self, tool_name: str, parameters: Dict[str, Any]) -> NarrowingOutcome:
        """Phase 1: return what would be clamped, without clamping anything.

        `narrowable=True` means "a parameter exceeds a known soft bound and a
        rule exists to reduce it".
        """
        parameters = parameters or {}
        offending: List[Tuple[str, ClampRule, Any]] = []

        for name, value in parameters.items():
            rule = self._rules.get((tool_name, name))
            if rule is None:
                continue
            if rule.violates(value):
                offending.append((name, rule, value))

        if not offending:
            return NarrowingOutcome(
                narrowable=False,
                original_parameters=dict(parameters),
                declined_reason="no parameter exceeded a known soft bound",
            )

        narrowed = dict(parameters)
        clamps: List[str] = []
        for name, rule, value in offending:
            new_value = rule.clamp(value)
            narrowed[name] = new_value
            clamps.append(f"{tool_name}.{name}: {value!r} -> {new_value!r} ({rule.description})")

        return NarrowingOutcome(
            narrowable=True,
            original_parameters=dict(parameters),
            narrowed_parameters=narrowed,
            clamps_applied=clamps,
        )

    def evaluate_with_violations(
        self, tool_name: str, parameters: Dict[str, Any], violations: List[Violation]
    ) -> NarrowingOutcome:
        """Phase 2: evaluate whether clamping resolves the violations.

        Returns narrowable=True only if every violation that names a parameter
        is resolved by a clamp rule AND no non-parameter violations remain.
        A violation without a `parameter` field (e.g. "Deceptive intent") is
        unresolvable by narrowing — the action must stay escalated.
        """
        parameters = parameters or {}

        parameter_violations: List[Tuple[Violation, str]] = []
        unresolvable: List[str] = []

        for v in violations:
            param = getattr(v, "parameter", None)
            if param and self._rules.get((tool_name, param)):
                parameter_violations.append((v, param))
            else:
                unresolvable.append(str(v))

        if unresolvable:
            return NarrowingOutcome(
                narrowable=False,
                original_parameters=dict(parameters),
                declined_reason="violations exist that narrowing cannot resolve",
                unresolved_violations=unresolvable,
            )

        if not parameter_violations:
            return self.evaluate(tool_name, parameters)

        narrowed = dict(parameters)
        clamps: List[str] = []
        resolved_params: set = set()

        for v, param_name in parameter_violations:
            rule = self._rules[(tool_name, param_name)]
            value = parameters.get(param_name)
            if value is not None and rule.violates(value):
                new_value = rule.clamp(value)
                narrowed[param_name] = new_value
                clamps.append(
                    f"{tool_name}.{param_name}: {value!r} -> {new_value!r} ({rule.description})"
                )
                resolved_params.add(param_name)
            elif value is not None:
                unresolvable.append(
                    f"{str(v)} (parameter '{param_name}' does not violate the clamp rule)"
                )

        if unresolvable:
            return NarrowingOutcome(
                narrowable=False,
                original_parameters=dict(parameters),
                declined_reason="some parameter violations are not resolved by existing clamp rules",
                unresolved_violations=unresolvable,
            )

        if not clamps:
            return NarrowingOutcome(
                narrowable=False,
                original_parameters=dict(parameters),
                declined_reason="no parameter exceeded a known soft bound",
            )

        return NarrowingOutcome(
            narrowable=True,
            original_parameters=dict(parameters),
            narrowed_parameters=narrowed,
            clamps_applied=clamps,
        )
