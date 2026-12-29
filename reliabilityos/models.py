"""Core domain models for ReliabilityOS. Stdlib dataclasses, JSON-serializable."""
from __future__ import annotations

import time
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


def _id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def now() -> float:
    return time.time()


class IncidentState(str, Enum):
    DETECTED = "detected"
    INVESTIGATING = "investigating"
    DIAGNOSED = "diagnosed"
    AWAITING_APPROVAL = "awaiting_approval"
    REMEDIATING = "remediating"
    VERIFYING = "verifying"
    RESOLVED = "resolved"
    OBSERVED = "observed"      # Observe mode terminal: reported, never executed
    FAILED = "failed"


# Explicit state machine: OBSERVE -> DETECT -> INVESTIGATE -> DECIDE ->
# AUTHORIZE -> EXECUTE -> VERIFY -> LEARN, mapped onto incident states.
ALLOWED_TRANSITIONS: dict[IncidentState, set[IncidentState]] = {
    IncidentState.DETECTED: {IncidentState.INVESTIGATING, IncidentState.FAILED},
    IncidentState.INVESTIGATING: {IncidentState.DIAGNOSED, IncidentState.FAILED},
    IncidentState.DIAGNOSED: {
        IncidentState.AWAITING_APPROVAL, IncidentState.REMEDIATING,
        IncidentState.OBSERVED, IncidentState.FAILED},
    IncidentState.AWAITING_APPROVAL: {
        IncidentState.REMEDIATING, IncidentState.OBSERVED, IncidentState.FAILED},
    IncidentState.REMEDIATING: {IncidentState.VERIFYING, IncidentState.FAILED},
    IncidentState.VERIFYING: {IncidentState.RESOLVED, IncidentState.FAILED,
                              IncidentState.INVESTIGATING},
    IncidentState.RESOLVED: set(),
    IncidentState.OBSERVED: set(),
    IncidentState.FAILED: {IncidentState.INVESTIGATING},
}


class InvalidTransition(Exception):
    """Raised when an incident state transition is not allowed."""


class ExecutionMode(str, Enum):
    OBSERVE = "observe"
    RECOMMEND = "recommend"
    AUTONOMOUS = "autonomous"


@dataclass
class Evidence:
    """A single observed fact. Conclusions must cite evidence ids."""
    kind: str            # metric | log | k8s_event | deployment | health | alert
    source: str          # e.g. prometheus, kubernetes, demo-provider
    summary: str
    detail: str = ""
    synthetic: bool = False
    timestamp: float = field(default_factory=now)
    id: str = field(default_factory=lambda: _id("ev"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Hypothesis:
    """A probable root cause. A hypothesis, not a fact, until verified."""
    title: str
    cause: str
    confidence: float            # 0..1, derived from evidence signals
    evidence_ids: list[str] = field(default_factory=list)
    remediation_kind: str = ""   # rollback_deployment | raise_memory_limit | ...
    id: str = field(default_factory=lambda: _id("hyp"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class RemediationAction:
    kind: str
    target: str
    description: str
    risk: str = "medium"         # low | medium | high
    status: str = "proposed"     # proposed|blocked|awaiting_approval|executed|verified|failed
    preconditions: list[str] = field(default_factory=list)
    rollback_note: str = ""
    timeout_s: int = 120
    id: str = field(default_factory=lambda: _id("act"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditEvent:
    actor: str                   # agent name, user, or policy engine
    action: str
    incident_id: str = ""
    detail: str = ""
    timestamp: float = field(default_factory=now)
    id: str = field(default_factory=lambda: _id("aud"))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Service:
    name: str
    namespace: str = "default"
    slo_target: float = 0.999
    mode: ExecutionMode = ExecutionMode.OBSERVE

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["mode"] = self.mode.value
        return d


@dataclass
class Incident:
    title: str
    service: str
    severity: str = "warning"    # info | warning | critical
    fingerprint: str = ""
    synthetic: bool = False
    state: IncidentState = IncidentState.DETECTED
    mode: ExecutionMode = ExecutionMode.OBSERVE
    evidence: list[Evidence] = field(default_factory=list)
    hypotheses: list[Hypothesis] = field(default_factory=list)
    remediation: RemediationAction | None = None
    timeline: list[str] = field(default_factory=list)
    postmortem: str = ""
    created_at: float = field(default_factory=now)
    id: str = field(default_factory=lambda: _id("inc"))

    def transition(self, to: IncidentState) -> None:
        """Move through the explicit state machine or raise."""
        if to not in ALLOWED_TRANSITIONS[self.state]:
            raise InvalidTransition(f"{self.state.value} -> {to.value} not allowed")
        self.timeline.append(f"state: {self.state.value} -> {to.value}")
        self.state = to

    def add_evidence(self, ev: Evidence) -> Evidence:
        self.evidence.append(ev)
        return ev

    @property
    def top_hypothesis(self) -> Hypothesis | None:
        return max(self.hypotheses, key=lambda h: h.confidence, default=None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "title": self.title, "service": self.service,
            "severity": self.severity, "fingerprint": self.fingerprint,
            "synthetic": self.synthetic, "state": self.state.value,
            "mode": self.mode.value, "created_at": self.created_at,
            "evidence": [e.to_dict() for e in self.evidence],
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "remediation": self.remediation.to_dict() if self.remediation else None,
            "timeline": list(self.timeline), "postmortem": self.postmortem,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Incident":
        inc = cls(title=d["title"], service=d["service"], severity=d["severity"],
                  fingerprint=d.get("fingerprint", ""), synthetic=d.get("synthetic", False),
                  state=IncidentState(d["state"]), mode=ExecutionMode(d["mode"]),
                  timeline=list(d.get("timeline", [])), postmortem=d.get("postmortem", ""),
                  created_at=d.get("created_at", now()), id=d["id"])
        inc.evidence = [Evidence(**e) for e in d.get("evidence", [])]
        inc.hypotheses = [Hypothesis(**h) for h in d.get("hypotheses", [])]
        if d.get("remediation"):
            inc.remediation = RemediationAction(**d["remediation"])
        return inc
