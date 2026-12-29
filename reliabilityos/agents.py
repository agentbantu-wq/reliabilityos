"""Specialized agents, policy engine, and the orchestrator control loop.

Agents are deterministic specialists with structured input/output in M1.
The interface (name, permissions, run(ctx)) is the same one an LLM-backed
agent or a third-party marketplace agent would implement later. Facts
(evidence) are kept separate from hypotheses; every hypothesis cites
evidence ids and carries a confidence derived from matched signals.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from .models import (AuditEvent, Evidence, ExecutionMode, Hypothesis,
                     Incident, IncidentState, RemediationAction)
from .providers import Provider
from .redaction import redact

# Actions considered low-risk enough to be allowlistable for Autonomous mode.
LOW_RISK_ACTIONS = {"restart_pods"}
# Never executed by this platform, in any mode.
FORBIDDEN_ACTIONS = {"delete_namespace", "delete_pvc", "terminate_instance",
                     "drop_database"}


@dataclass
class AgentContext:
    incident: Incident
    provider: Provider
    audit: list[AuditEvent] = field(default_factory=list)
    deadline: float = field(default_factory=lambda: time.time() + 60)

    def log(self, actor: str, action: str, detail: str = "") -> None:
        self.audit.append(AuditEvent(actor=actor, action=action,
                                     incident_id=self.incident.id,
                                     detail=redact(detail)))
        self.incident.timeline.append(f"{actor}: {action}" +
                                      (f" — {detail}" if detail else ""))

    def check_deadline(self, actor: str) -> None:
        if time.time() > self.deadline:
            raise TimeoutError(f"{actor} exceeded bounded execution deadline")


class Agent:
    name = "agent"
    permissions: tuple[str, ...] = ("read",)
    implemented = True

    def run(self, ctx: AgentContext):  # pragma: no cover - overridden
        raise NotImplementedError


class _EvidenceAgent(Agent):
    """Base for agents that gather one kind of evidence from the provider."""
    fetch = ""

    def run(self, ctx: AgentContext) -> list[Evidence]:
        ctx.check_deadline(self.name)
        items = getattr(ctx.provider, self.fetch)(ctx.incident.service)
        for ev in items:
            ctx.incident.add_evidence(ev)
        ctx.log(self.name, f"gathered {len(items)} {self.fetch} evidence item(s)",
                "; ".join(e.summary for e in items)[:240])
        return items


class AlertIntelligenceAgent(Agent):
    name = "alert-intelligence"

    def run(self, ctx: AgentContext) -> str:
        ctx.check_deadline(self.name)
        inc = ctx.incident
        text = inc.title.lower()
        if any(k in text for k in ("crashloop", "oom", "down", "5xx", "pool", "saturation",
                 "certificate", "tls", "expir", "dependency",
                 "availabilityzone", "azdegrad", "node",
                 "latency", "throttl", "sloburn",
                 "schema", "migration", "rollout",
                 "disk", "enospc", "volume", "pvc")):
            inc.severity = "critical"
        ctx.log(self.name, f"severity classified {inc.severity}",
                f"service={inc.service}")
        return inc.severity


class LogInvestigationAgent(_EvidenceAgent):
    name, fetch = "log-investigation", "logs"


class MetricsInvestigationAgent(_EvidenceAgent):
    name, fetch = "metrics-investigation", "metrics"


class KubernetesInvestigationAgent(_EvidenceAgent):
    name, fetch = "kubernetes-investigation", "k8s_events"


class DeploymentCorrelationAgent(_EvidenceAgent):
    name, fetch = "deployment-correlation", "deployments"


# Hypothesis templates: (title, cause, remediation, [(signal, weight), ...]).
# A signal matches when any evidence summary/detail contains it (lowercase).
# Confidence = matched weight / total weight, capped at 0.97. Nothing is
# asserted without matched evidence — no match, no hypothesis.
_HYPOTHESES = [
    ("Bad deployment: invalid configuration",
     "A recent deployment introduced an invalid config value; the process "
     "exits during startup, producing CrashLoopBackOff.",
     "rollback_deployment",
     [("invalid configuration", 0.35), ("crashloopbackoff", 0.25),
      ("after v2 rollout", 0.25), ("restarts_total", 0.15)]),
    ("Memory exhaustion: limit too low for current load",
     "Container memory demand exceeds its limit; the kernel OOM-kills the "
     "process (exit 137) and Kubernetes restarts it.",
     "raise_memory_limit",
     [("oomkilled", 0.35), ("outofmemoryerror", 0.25),
      ("99% of", 0.25), ("restarts_total", 0.15)]),
    ("Database connection pool exhaustion",
     "Per-pod connection pool is saturated after traffic growth; requests "
     "queue waiting for a pooled connection while the database server "
     "itself still has connection headroom.",
     "increase_db_connection_pool",
     [("connection pool exhausted", 0.3),
      ("timeout acquiring connection", 0.25),
      ("db connection pool wait", 0.2),
      ("headroom", 0.25)]),
    ("TLS certificate expired: auto-renewal suspended",
     "The ingress TLS certificate passed its notAfter time because "
     "auto-renewal was suspended and never re-enabled; pods are healthy "
     "but clients fail x509 validation during the TLS handshake.",
     "renew_certificate",
     [("certificate has expired", 0.35), ("tls handshake", 0.25),
      ("auto-renewal", 0.25), ("notafter", 0.15)]),
    ("Downstream dependency failure: circuit breaker not shedding load",
     "A downstream dependency is returning errors/timeouts while local "
     "pods are healthy; retries amplify load because the circuit "
     "breaker is still closed and no degraded fallback is engaged.",
     "enable_dependency_circuit_breaker",
     [("downstream dependency", 0.3), ("circuit breaker", 0.3),
      ("payments-gateway", 0.2), ("retry amplification", 0.2)]),
    ("Availability zone impairment: nodes lost in one AZ",
     "A cloud availability zone is impaired (provider-confirmed, nodes "
     "NotReady, pods pending/evicted there) while healthy zones have "
     "spare capacity; surviving replicas are saturated by shifted load.",
     "shift_traffic_to_healthy_azs",
     [("availability zone", 0.3), ("notready", 0.25),
      ("az impairment", 0.25), ("spare capacity", 0.2)]),
    ("CPU throttling: cpu limit too low for current traffic",
     "The container cpu limit is below current demand; CFS throttling "
     "starves runnable handlers, driving a p95 latency regression and "
     "fast SLO error-budget burn while database/external spans stay "
     "fast and pods never restart.",
     "raise_cpu_limit",
     [("cpu throttling", 0.35), ("throttled periods", 0.25),
      ("latency regression", 0.2), ("cpu limit", 0.2)]),
    ("Bad rollout with irreversible schema migration: rollback unsafe",
     "The new revision shipped an irreversible schema migration "
     "(legacy column dropped in the same release, no down migration, "
     "expand-contract skipped) and writes wrong values into the new "
     "column. The previous revision queries the dropped column, so "
     "rollback would break every query — the only safe path is a "
     "forward fix (hotfix + idempotent data repair).",
     "forward_fix_deployment",
     [("irreversible schema migration", 0.3), ("rollback unsafe", 0.25),
      ("amount mismatch", 0.25), ("total_minor", 0.2)]),
    ("Disk saturation: PVC full of rotated logs, retention disabled",
     "The persistent volume is 99% full because rotated debug logs "
     "accumulated after log retention was disabled and never "
     "re-enabled; writes fail with ENOSPC while reads and compute "
     "stay healthy. Application data is a small share of the volume, "
     "so expanding first would only delay refill — the fix is to "
     "purge rotated logs past the retention window (central copies "
     "verified) and re-enable retention.",
     "purge_rotated_logs_and_fix_retention",
     [("no space left on device", 0.3), ("rotated debug logs", 0.25),
      ("log retention", 0.25), ("volume 99% full", 0.2)]),
    ("Downstream dependency failure",
     "A dependency is failing health checks / returning errors.",
     "restart_pods",
     [("connection refused", 0.4), ("readiness probe failed", 0.3),
      ("5xx error rate", 0.3)]),
]


class RootCauseAnalysisAgent(Agent):
    name = "root-cause-analysis"

    def run(self, ctx: AgentContext) -> list[Hypothesis]:
        ctx.check_deadline(self.name)
        evidence = ctx.incident.evidence
        hyps: list[Hypothesis] = []
        for title, cause, remediation, signals in _HYPOTHESES:
            matched, ids = 0.0, []
            for signal, weight in signals:
                hits = [e for e in evidence
                        if signal in (e.summary + " " + e.detail).lower()]
                if hits:
                    matched += weight
                    ids.extend(e.id for e in hits)
            if matched > 0:
                hyps.append(Hypothesis(
                    title=title, cause=cause,
                    confidence=round(min(matched, 0.97), 2),
                    evidence_ids=sorted(set(ids)),
                    remediation_kind=remediation))
        hyps.sort(key=lambda h: h.confidence, reverse=True)
        ctx.incident.hypotheses = hyps
        top = hyps[0] if hyps else None
        ctx.log(self.name, "RCA complete",
                f"top={top.title!r} confidence={top.confidence} "
                f"evidence={len(top.evidence_ids)}" if top else "no hypothesis matched evidence")
        return hyps


_REMEDIATION_SPECS = {
    "rollback_deployment": ("medium", "Roll back deployment to previous revision",
                            ["previous revision exists", "no schema migration in bad revision"],
                            "re-deploy the bad revision if rollback itself fails health checks"),
    "raise_memory_limit": ("medium", "Raise container memory limit (512Mi -> 1Gi) and roll out",
                           ["node capacity headroom >= 512Mi", "limit change reviewed"],
                           "revert limit to 512Mi via deployment patch"),
    "restart_pods": ("low", "Rolling restart of unhealthy pods",
                     ["at least one replica healthy or PDB allows disruption"],
                     "restart is self-rolling-back; old pods retained until new ready"),
    "increase_db_connection_pool": (
        "medium", "Raise per-pod DB connection pool 20 -> 50 and roll out",
        ["db server max_connections headroom verified (active << max)",
         "no connection leak evidence; waits are queueing, not leaks"],
        "revert pool size to 20 via deployment patch"),
    "renew_certificate": (
        "medium", "Renew the ingress TLS certificate, re-enable "
        "auto-renewal, and reload the ingress",
        ["domain-control validation (ACME DNS/HTTP challenge) can complete",
         "issuer reachable and new certificate chain verified before reload",
         "auto-renewal re-enabled so expiry does not recur"],
        "previous certificate is expired, so rollback only restores the "
        "prior (broken) state; keep the renewed cert and fix forward"),
    "enable_dependency_circuit_breaker": (
        "medium", "Open the circuit breaker for the failing dependency, "
        "serve the degraded fallback, and cap retries with backoff",
        ["degraded fallback path exists and has been tested",
         "half-open probe and auto-close thresholds configured so "
         "recovery is detected without manual intervention",
         "dependency-side failure confirmed (provider degraded); not "
         "a local auth/config fault the breaker would mask"],
        "close the breaker and restore normal retry policy once the "
        "dependency error rate returns to baseline"),
    "shift_traffic_to_healthy_azs": (
        "medium", "Shift traffic and replicas out of the impaired "
        "availability zone into healthy zones; cordon impaired-zone "
        "nodes until the provider clears the impairment",
        ["healthy-zone spare capacity verified >= impaired-zone load",
         "stateful workloads have replicas/data in healthy zones "
         "(no sole-copy data stranded in the impaired zone)",
         "provider confirms impairment is zone-scoped, not regional"],
        "remove the zone cordon/affinity override and rebalance "
        "replicas once the impaired zone reports healthy"),
    "raise_cpu_limit": (
        "medium", "Raise container cpu limit 500m -> 1500m (cpu "
        "request unchanged at 500m) and roll out",
        ["node cpu headroom verified (nodes 57% idle) so the higher "
         "limit cannot starve neighbouring workloads",
         "throttling evidence present and db/external spans fast, "
         "so this is not masking a dependency or I/O fault",
         "limit-only change: request unchanged, so scheduling and "
         "binpacking are unaffected"],
        "revert cpu limit to 500m via deployment patch"),
    "forward_fix_deployment": (
        "high", "Forward-fix only: deploy hotfix correcting the "
        "total_minor unit conversion, then run the idempotent data-"
        "repair job for rows written since the bad rollout. Do NOT "
        "roll back — the previous revision queries the dropped column",
        ["rollback explicitly ruled out in evidence (previous revision "
         "queries the dropped orders.total_cents column)",
         "verified database backup/snapshot taken before the repair "
         "job runs",
         "data-repair dry-run row count matches the affected window "
         "and the repair is idempotent (safe to re-run)",
         "hotfix canaried on one replica with amount-mismatch error "
         "rate watched before full rollout"],
        "no rollback to the pre-migration revision exists; reverting "
        "the hotfix returns to the faulty revision, so fix forward "
        "again. Restore-from-backup is a human-only last resort with "
        "a data-loss window — never automated"),
    "purge_rotated_logs_and_fix_retention": (
        "high", "Delete only rotated debug logs older than the 30d "
        "retention window from the PVC, then re-enable log retention "
        "(compress + delete) so the volume cannot refill. Active log, "
        "audit log, and application data are never touched; the PVC "
        "itself is never deleted",
        ["central log store copies of every file to be deleted "
         "verified by count and checksum before deletion",
         "deletion set is rotated debug logs past the retention "
         "window only — active log, audit log, and application data "
         "explicitly excluded and listed before execution",
         "retention policy permits deletion at this age and no "
         "preservation duty applies to these files",
         "retention job re-enabled and dry-run verified in the same "
         "change, so growth is bounded after the purge"],
        "deleted rotated logs cannot be restored locally; the "
        "verified central copies are the recovery path. If central "
        "verification cannot be shown, do not purge — expand the PVC "
        "for headroom instead"),
    "expand_pvc": (
        "medium", "Expand the PVC (20Gi -> 40Gi) to buy headroom "
        "without deleting anything",
        ["StorageClass allowVolumeExpansion confirmed and filesystem "
         "resize path (online vs pod restart) known",
         "volume snapshot/backup taken before expansion",
         "growth source identified — expansion only buys time if "
         "growth is unbounded (e.g. retention still broken)",
         "recurring storage cost of the larger volume approved"],
        "PVC expansion is effectively one-way (volumes generally "
        "cannot shrink); reverting means migrating to a new smaller "
        "volume. Deleting the PVC is forbidden in all modes"),
    "scale_workload": ("low", "Scale workload replicas up",
                       ["node capacity available"], "scale back to previous replica count"),
}


def rollback_blocked_by_evidence(evidence: list[Evidence]) -> str | None:
    """Return why rollback is unsafe, or None if no evidence blocks it.

    A rollback after an irreversible schema migration (dropped/renamed
    column the old revision still queries, no down migration) turns a
    partial outage into a total one. This check is evidence-driven,
    not scenario-driven: any incident whose gathered facts say the
    migration is irreversible / rollback is unsafe gets the guard,
    whatever hypothesis won. Approval does not override it — the
    AUTHORIZE step re-checks before executing.
    """
    text = " ".join((e.summary + " " + e.detail).lower() for e in evidence)
    if "rollback unsafe" in text:
        return ("evidence states rollback is unsafe (previous revision "
                "depends on schema the migration removed)")
    if "irreversible" in text and "migration" in text:
        return ("evidence shows an irreversible schema migration with "
                "no down migration; rollback is not a safe action")
    return None


def log_purge_blocked_by_evidence(evidence: list[Evidence]) -> str | None:
    """Return why purging logs is unsafe, or None if not blocked.

    Freeing disk by deleting logs is only safe when the files are
    past retention AND another verified copy exists. If the evidence
    says these logs are the sole copy, were never shipped centrally,
    or are under a preservation duty (legal hold / audit retention),
    deletion destroys evidence that cannot be recreated. The safe
    fallback is expanding the volume for headroom. Approval does
    not override this guard — AUTHORIZE re-checks before executing.
    Phrases are deliberately specific so that positive evidence
    ("central copies verified", "retention policy permits") does
    not trip it.
    """
    text = " ".join((e.summary + " " + e.detail).lower() for e in evidence)
    if "sole copy" in text or "only copy" in text:
        return ("evidence states these logs are the sole copy; "
                "purging them would destroy unrecoverable data")
    if "not shipped to" in text or "never shipped" in text:
        return ("evidence states the logs were not shipped to a "
                "central store; no verified second copy exists")
    if "legal hold" in text or "preservation duty" in text:
        return ("evidence states a legal hold / preservation duty "
                "applies; deletion is prohibited regardless of age")
    if "audit retention requires" in text:
        return ("evidence states audit retention requires keeping "
                "these logs; they are not purgeable debug logs")
    return None


class RemediationAgent(Agent):
    name = "remediation"
    permissions = ("read", "execute:policy-approved")

    def propose(self, ctx: AgentContext) -> RemediationAction | None:
        top = ctx.incident.top_hypothesis
        if top is None or top.remediation_kind not in _REMEDIATION_SPECS:
            ctx.log(self.name, "no remediation proposed (no grounded hypothesis)")
            return None
        kind = top.remediation_kind
        if kind == "purge_rotated_logs_and_fix_retention":
            blocked = log_purge_blocked_by_evidence(ctx.incident.evidence)
            if blocked:
                # Never propose deleting logs the evidence says must
                # be kept; buy headroom by expanding instead.
                ctx.log("policy-engine", "log purge proposal blocked",
                        blocked + "; proposing expand_pvc")
                kind = "expand_pvc"
        if kind == "rollback_deployment":
            blocked = rollback_blocked_by_evidence(ctx.incident.evidence)
            if blocked:
                # Never propose a rollback the evidence says is unsafe;
                # substitute the forward-fix path instead.
                ctx.log("policy-engine", "rollback proposal blocked",
                        blocked + "; proposing forward_fix_deployment")
                kind = "forward_fix_deployment"
        risk, desc, pre, rollback = _REMEDIATION_SPECS[kind]
        action = RemediationAction(
            kind=kind, target=ctx.incident.service,
            description=desc, risk=risk, preconditions=pre,
            rollback_note=rollback)
        ctx.incident.remediation = action
        ctx.log(self.name, f"proposed {action.kind} (risk={risk})", desc)
        return action


class PolicyEngine:
    """Authorize step of the control loop. Default mode is Observe."""

    def __init__(self, autonomous_allowlist: set[str] | None = None):
        self.allowlist = set(autonomous_allowlist or LOW_RISK_ACTIONS)

    def authorize(self, action: RemediationAction, mode: ExecutionMode,
                  approved: bool = False) -> tuple[bool, str]:
        if action.kind in FORBIDDEN_ACTIONS:
            return False, f"{action.kind} is forbidden in all modes"
        if mode is ExecutionMode.OBSERVE:
            return False, "Observe mode: analysis only, execution refused"
        if mode is ExecutionMode.RECOMMEND:
            if approved:
                return True, "Recommend mode: explicit approval recorded"
            return False, "Recommend mode: waiting for explicit approval"
        # Autonomous: only explicitly allowlisted low-risk actions.
        if action.kind in self.allowlist and action.risk == "low":
            return True, f"Autonomous mode: {action.kind} is allowlisted low-risk"
        return False, (f"Autonomous mode: {action.kind} (risk={action.risk}) "
                       "is not allowlisted; approval required")


class VerificationAgent(Agent):
    name = "verification"

    def run(self, ctx: AgentContext) -> dict:
        ctx.check_deadline(self.name)
        health = ctx.provider.health(ctx.incident.service)
        ev = Evidence(kind="health", source="verification",
                      summary=f"health check: healthy={health['healthy']} "
                              f"error_rate={health['error_rate']:.1%} "
                              f"restarts_rising={health['restarts_rising']}",
                      synthetic=bool(health.get("synthetic")))
        ctx.incident.add_evidence(ev)
        ctx.log(self.name, "recovery verification", ev.summary)
        return health


class PostmortemAgent(Agent):
    name = "postmortem-generation"

    def run(self, ctx: AgentContext) -> str:
        inc = ctx.incident
        top = inc.top_hypothesis
        lines = [
            f"# Postmortem: {inc.title}",
            "",
            f"- Incident: `{inc.id}`  Service: `{inc.service}`  "
            f"Severity: {inc.severity}  State: {inc.state.value}",
            f"- Mode: {inc.mode.value}"
            + ("  **SYNTHETIC DEMO DATA**" if inc.synthetic else ""),
            "",
            "## Facts (evidence)",
        ]
        lines += [f"- [{e.kind}/{e.source}] {e.summary}"
                  + (f" — {e.detail}" if e.detail else "")
                  for e in inc.evidence]
        lines += ["", "## Probable root cause (hypothesis)"]
        if top:
            lines.append(f"**{top.title}** (confidence {top.confidence:.0%}, "
                         f"{len(top.evidence_ids)} supporting evidence items)")
            lines.append(top.cause)
        else:
            lines.append("No hypothesis was grounded in the gathered evidence.")
        lines += ["", "## Remediation"]
        if inc.remediation:
            a = inc.remediation
            lines.append(f"- {a.kind} on {a.target}: {a.description} "
                         f"(risk {a.risk}, status {a.status})")
            lines.append(f"- Rollback strategy: {a.rollback_note}")
        else:
            lines.append("- None executed.")
        lines += ["", "## Timeline"] + [f"- {t}" for t in inc.timeline]
        lines += ["", "## Follow-ups",
                  "- Add alert on restart-rate burn before user impact.",
                  "- Gate deploys on config validation in CI.",
                  "- Review SLO burn-rate alerts for this service."]
        inc.postmortem = redact("\n".join(lines))
        ctx.log(self.name, "postmortem generated",
                f"{len(inc.postmortem)} chars")
        return inc.postmortem


class _StubAgent(Agent):
    """Registered interface only — returns explicit not-implemented.

    Never fabricates results for capabilities that do not exist yet.
    """
    implemented = False

    def run(self, ctx: AgentContext) -> dict:
        ctx.log(self.name, "not implemented in M1 (interface registered)")
        return {"agent": self.name, "status": "not_implemented"}


class TracingAgent(Agent):
    """Aggregates provider spans: error spans + slowest span as evidence.

    Honest no-data: providers without traces() (or with none) yield
    {"status": "no_data"} and no fabricated evidence.
    """
    name = "distributed-tracing"

    def run(self, ctx: AgentContext) -> dict:
        ctx.check_deadline(self.name)
        fetch = getattr(ctx.provider, "traces", None)
        spans = fetch(ctx.incident.service) if fetch else []
        if not spans:
            ctx.log(self.name, "no trace data from provider (no_data)")
            return {"agent": self.name, "status": "no_data", "spans": 0}
        errors = [s for s in spans if s.get("error")]
        slowest = max(spans, key=lambda s: s.get("duration_ms", 0))
        ev = Evidence(
            kind="trace", source="tracing",
            summary=(f"{len(spans)} spans, {len(errors)} error span(s); "
                     f"slowest: {slowest.get('name', '?')} "
                     f"{slowest.get('duration_ms', 0)}ms"),
            detail="; ".join(
                f"{s.get('name', '?')} {s.get('duration_ms', 0)}ms"
                + (" ERROR" if s.get("error") else "") for s in spans),
            synthetic=bool(spans[0].get("synthetic"))
            or bool(getattr(ctx.provider, "synthetic", False)))
        ctx.incident.add_evidence(ev)
        ctx.log(self.name, "trace analysis complete", ev.summary)
        return {"agent": self.name, "status": "ok", "spans": len(spans),
                "error_spans": len(errors),
                "slowest": slowest.get("name", "")}


class CloudInfrastructureAgent(Agent):
    """Read-only cloud findings from the provider (AZ/node posture).

    Problem findings (warning+) and capacity info become evidence;
    an all-ok posture is a passed check with nothing fabricated.
    NEVER terminates/cordons/moves anything. Providers without
    cloud_findings() yield honest no_data. Findings are redacted.
    """
    name = "cloud-infrastructure"

    def run(self, ctx: AgentContext) -> dict:
        ctx.check_deadline(self.name)
        fetch = getattr(ctx.provider, "cloud_findings", None)
        findings = fetch(ctx.incident.service) if fetch else None
        if findings is None:
            ctx.log(self.name, "no cloud findings from provider (no_data)")
            return {"agent": self.name, "status": "no_data", "findings": 0}
        notable = [f for f in findings
                   if f.get("severity") in ("info", "warning", "high",
                                            "critical")]
        problems = [f for f in findings
                    if f.get("severity") in ("warning", "high", "critical")]
        for f in notable:
            ev = Evidence(
                kind="cloud", source="cloud-infrastructure",
                summary=redact(f"[{f.get('severity')}] "
                               f"{f.get('summary', f.get('check', '?'))}"),
                detail=redact(f.get("detail", "")),
                synthetic=bool(f.get("synthetic"))
                or bool(getattr(ctx.provider, "synthetic", False)))
            ctx.incident.add_evidence(ev)
        ctx.log(self.name, "cloud analysis complete (read-only)",
                f"{len(findings)} check(s), {len(problems)} problem "
                "finding(s)"
                + ("; " + "; ".join(f.get("summary", "") for f in problems)
                   if problems else "; posture ok"))
        return {"agent": self.name, "status": "ok",
                "checks": len(findings), "findings": len(problems)}


class SLOIntelligenceAgent(Agent):
    """Burn-rate / error-budget analysis over the provider's SLO window.

    Math in reliabilityos.slo. Honest no-data when the provider exposes
    no slo_window() counts — never invents request numbers.
    """
    name = "slo-intelligence"

    def run(self, ctx: AgentContext) -> dict:
        from . import slo as slo_math
        ctx.check_deadline(self.name)
        fetch = getattr(ctx.provider, "slo_window", None)
        window = fetch(ctx.incident.service) if fetch else None
        if not window or not window.get("total"):
            ctx.log(self.name, "no SLO window data from provider (no_data)")
            return {"agent": self.name, "status": "no_data"}
        summary = slo_math.slo_summary(window["good"], window["total"],
                                       window.get("target", 0.999))
        ev = Evidence(
            kind="slo", source="slo-intelligence",
            summary=(f"SLO {summary['target']:.1%} window "
                     f"{window.get('window', '?')}: availability "
                     f"{summary['availability']:.2%}, burn rate "
                     f"{summary['burn_rate']:.1f}x "
                     f"({summary['burn_alert']}), error budget remaining "
                     f"{summary['error_budget_remaining']:.0%}"),
            detail=f"good={window['good']:.0f} total={window['total']:.0f}",
            synthetic=bool(window.get("synthetic"))
            or bool(getattr(ctx.provider, "synthetic", False)))
        ctx.incident.add_evidence(ev)
        ctx.log(self.name, "SLO analysis complete", ev.summary)
        return {"agent": self.name, "status": "ok", **summary}


class CostOptimizationAgent(Agent):
    """Read-only cost findings from the provider (idle/oversized).

    Findings become evidence with estimated monthly savings summed
    (only well-formed non-negative numbers count). This agent NEVER
    terminates, deletes, or resizes anything — it reports; a human
    decides. Providers without cost_findings() yield honest no_data.
    """
    name = "cost-optimization"

    def run(self, ctx: AgentContext) -> dict:
        ctx.check_deadline(self.name)
        fetch = getattr(ctx.provider, "cost_findings", None)
        findings = fetch(ctx.incident.service) if fetch else None
        if findings is None:
            ctx.log(self.name, "no cost findings from provider (no_data)")
            return {"agent": self.name, "status": "no_data", "findings": 0}
        savings = 0.0
        for f in findings:
            amount = f.get("monthly_savings_usd")
            valid = (isinstance(amount, (int, float))
                     and not isinstance(amount, bool) and amount >= 0)
            if valid:
                savings += float(amount)
            ev = Evidence(
                kind="cost", source="cost-optimization",
                summary=redact(
                    f"[{f.get('severity', 'info')}] "
                    f"{f.get('summary', f.get('check', '?'))}"
                    + (f" (est. ${amount:.0f}/mo)" if valid else "")),
                detail=redact(f.get("detail", "")),
                synthetic=bool(f.get("synthetic"))
                or bool(getattr(ctx.provider, "synthetic", False)))
            ctx.incident.add_evidence(ev)
        ctx.log(self.name, "cost analysis complete (read-only; no "
                "resources changed)",
                f"{len(findings)} finding(s), estimated savings "
                f"${savings:.0f}/mo")
        return {"agent": self.name, "status": "ok",
                "findings": len(findings),
                "estimated_monthly_savings_usd": round(savings, 2)}


class SecurityAnalysisAgent(Agent):
    """Read-only security/configuration findings from the provider.

    Checks today: TLS certificate expiry + auto-renewal posture (the
    provider's security_findings()). Findings at warning+ become
    evidence; an all-ok posture is recorded as a passed check with no
    problem evidence fabricated. Providers without security_findings()
    yield honest no_data. Never includes secret values (findings are
    redacted before they become evidence).
    """
    name = "security-analysis"

    def run(self, ctx: AgentContext) -> dict:
        ctx.check_deadline(self.name)
        fetch = getattr(ctx.provider, "security_findings", None)
        findings = fetch(ctx.incident.service) if fetch else None
        if findings is None:
            ctx.log(self.name, "no security findings from provider (no_data)")
            return {"agent": self.name, "status": "no_data", "findings": 0}
        problems = [f for f in findings
                    if f.get("severity") in ("warning", "high", "critical")]
        for f in problems:
            ev = Evidence(
                kind="security", source="security-analysis",
                summary=redact(f"[{f.get('severity')}] "
                               f"{f.get('summary', f.get('check', '?'))}"),
                detail=redact(f.get("detail", "")),
                synthetic=bool(f.get("synthetic"))
                or bool(getattr(ctx.provider, "synthetic", False)))
            ctx.incident.add_evidence(ev)
        ctx.log(self.name, "security analysis complete",
                f"{len(findings)} check(s), {len(problems)} problem finding(s)"
                + ("; " + "; ".join(f.get("summary", "") for f in problems)
                   if problems else "; posture ok"))
        return {"agent": self.name, "status": "ok",
                "checks": len(findings), "findings": len(problems)}


AGENT_REGISTRY: dict[str, Agent] = {a.name: a for a in [
    AlertIntelligenceAgent(), LogInvestigationAgent(),
    MetricsInvestigationAgent(), KubernetesInvestigationAgent(),
    DeploymentCorrelationAgent(), RootCauseAnalysisAgent(),
    RemediationAgent(), VerificationAgent(), PostmortemAgent(),
    TracingAgent(), CloudInfrastructureAgent(), SLOIntelligenceAgent(),
    CostOptimizationAgent(), SecurityAnalysisAgent(),
]}
# Orchestrator is the 14th agent; it coordinates the registry above.


class Orchestrator:
    """Bounded deterministic control loop over the specialist agents."""

    name = "orchestrator"
    MAX_STEPS = 20

    def __init__(self, policy: PolicyEngine | None = None):
        self.policy = policy or PolicyEngine()

    def investigate(self, incident: Incident, provider: Provider,
                    audit: list[AuditEvent] | None = None) -> AgentContext:
        """DETECT -> INVESTIGATE -> DIAGNOSE -> propose remediation."""
        ctx = AgentContext(incident=incident, provider=provider,
                           audit=audit if audit is not None else [])
        ctx.log(self.name, "investigation started",
                f"mode={incident.mode.value} synthetic={incident.synthetic}")
        incident.transition(IncidentState.INVESTIGATING)
        for name in ("alert-intelligence", "metrics-investigation",
                     "log-investigation", "kubernetes-investigation",
                     "deployment-correlation", "distributed-tracing",
                     "slo-intelligence", "security-analysis",
                     "cost-optimization", "cloud-infrastructure",
                     "root-cause-analysis"):
            AGENT_REGISTRY[name].run(ctx)
        incident.transition(IncidentState.DIAGNOSED)
        AGENT_REGISTRY["remediation"].propose(ctx)  # type: ignore[attr-defined]
        return ctx

    def authorize_and_execute(self, ctx: AgentContext,
                              approved: bool = False) -> bool:
        """AUTHORIZE -> EXECUTE -> VERIFY. Returns True iff resolved."""
        inc = ctx.incident
        action = inc.remediation
        if action is None:
            inc.transition(IncidentState.OBSERVED)
            ctx.log(self.name, "no remediation; incident observed only")
            return False
        if action.kind == "purge_rotated_logs_and_fix_retention":
            # Defense in depth: even a manually-set or previously
            # approved purge is refused when the evidence says the
            # logs must be preserved. Approval cannot override.
            blocked = log_purge_blocked_by_evidence(inc.evidence)
            if blocked:
                action.status = "blocked"
                ctx.log("policy-engine",
                        "log purge execution refused", blocked)
                if inc.state in (IncidentState.DIAGNOSED,
                                 IncidentState.AWAITING_APPROVAL):
                    inc.transition(IncidentState.OBSERVED)
                AGENT_REGISTRY["postmortem-generation"].run(ctx)
                return False
        if action.kind == "rollback_deployment":
            # Defense in depth: even a manually-set or previously
            # approved rollback is refused when the evidence says the
            # migration was irreversible. Approval cannot override.
            blocked = rollback_blocked_by_evidence(inc.evidence)
            if blocked:
                action.status = "blocked"
                ctx.log("policy-engine",
                        "rollback execution refused", blocked)
                if inc.state in (IncidentState.DIAGNOSED,
                                 IncidentState.AWAITING_APPROVAL):
                    inc.transition(IncidentState.OBSERVED)
                AGENT_REGISTRY["postmortem-generation"].run(ctx)
                return False
        allowed, reason = self.policy.authorize(action, inc.mode, approved)
        ctx.log("policy-engine", "authorization decision", reason)
        if not allowed:
            if inc.mode is ExecutionMode.OBSERVE:
                action.status = "blocked"
                inc.transition(IncidentState.OBSERVED)
            else:
                action.status = "awaiting_approval"
                if inc.state is IncidentState.DIAGNOSED:
                    inc.transition(IncidentState.AWAITING_APPROVAL)
            return False
        if inc.state is IncidentState.DIAGNOSED:
            inc.transition(IncidentState.AWAITING_APPROVAL)
        inc.transition(IncidentState.REMEDIATING)
        result = ctx.provider.execute(action)
        action.status = "executed"
        ctx.log("remediation", f"executed {action.kind}", str(result.get("detail", "")))
        inc.transition(IncidentState.VERIFYING)
        health = AGENT_REGISTRY["verification"].run(ctx)
        if health["healthy"] and not health["restarts_rising"]:
            action.status = "verified"
            inc.transition(IncidentState.RESOLVED)
            ctx.log(self.name, "incident resolved and verified")
            AGENT_REGISTRY["postmortem-generation"].run(ctx)
            return True
        inc.transition(IncidentState.FAILED)
        ctx.log(self.name, "verification failed; incident NOT resolved")
        AGENT_REGISTRY["postmortem-generation"].run(ctx)
        return False

    def run_full(self, incident: Incident, provider: Provider,
                 approved: bool = False,
                 audit: list[AuditEvent] | None = None) -> AgentContext:
        ctx = self.investigate(incident, provider, audit)
        self.authorize_and_execute(ctx, approved=approved)
        if not incident.postmortem:
            AGENT_REGISTRY["postmortem-generation"].run(ctx)
        return ctx
