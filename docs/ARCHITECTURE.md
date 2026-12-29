# ReliabilityOS Architecture

## Control loop

```
OBSERVE → DETECT → INVESTIGATE → DECIDE → AUTHORIZE → EXECUTE → VERIFY → LEARN
```

Every incident moves through an explicit state machine
(`reliabilityos/models.py`, invalid transitions raise `InvalidTransition`):

```
detected → investigating → diagnosed ─┬→ awaiting_approval → remediating → verifying ─┬→ resolved
                                      ├→ observed (Observe mode / no grounded fix)     └→ failed
                                      └→ remediating (allowlisted autonomous action)
```

## Agents (14 from the master prompt + verification specialist)

Deterministic specialists with structured I/O, permissions, deadlines, and
audit logging. The same interface (`name`, `permissions`, `run(ctx)`) is what
an LLM-backed or third-party marketplace agent implements later; M1 reasoning
is evidence-signal scoring, not an LLM, so conclusions are reproducible and
never invented.

| Agent | Responsibility | M1 status |
|---|---|---|
| Orchestrator | Bounded coordination of the control loop | ✅ |
| Alert Intelligence | Severity classification, dedupe (adapter layer) | ✅ |
| Log Investigation | Gather + redact log evidence | ✅ |
| Metrics Investigation | Gather metric evidence (Prometheus-shaped) | ✅ |
| Distributed Tracing | Span error/slowest aggregation → trace evidence; honest `no_data` without provider spans | ✅ (Dec 19) |
| Kubernetes Investigation | Events (BackOff/OOMKilled/Unhealthy) | ✅ |
| Cloud Infrastructure | AZ/node impairment + healthy-zone capacity over provider `cloud_findings()`; read-only, honest `no_data` | ✅ (Dec 22) |
| Deployment Correlation | Correlate failure onset with deploys | ✅ |
| Root Cause Analysis | Evidence-weighted hypotheses + confidence | ✅ |
| Remediation | Propose action w/ risk, preconditions, rollback, timeout; policy-gated execution | ✅ |
| Verification | Post-execution health re-check | ✅ |
| SLO Intelligence | Availability/budget/burn over provider `slo_window()` counts; honest `no_data` without counts | ✅ (Dec 19) |
| Cost Optimization | Idle/oversized findings + savings estimate over provider `cost_findings()`; read-only, never terminates; honest `no_data` | ✅ (Dec 21) |
| Security Analysis | TLS cert expiry/auto-renewal findings over provider `security_findings()`; honest `no_data` without checks | ✅ (Dec 20) |
| Postmortem Generation | Markdown RCA report from evidence + timeline | ✅ |

All 14 registry agents are real as of Dec 22 (cloud was the last stub); agents without provider data return honest `no_data`, never fake results.

## Adapters / providers

Agents consume one provider interface (`metrics/logs/k8s_events/deployments/
health/execute`), so environments are interchangeable:

- **DemoProvider** — deterministic synthetic cluster with fault injection
  (CrashLoopBackOff from a bad config deploy; OOMKilled from a low memory
  limit; DB connection-pool exhaustion after traffic growth, DB server
  headroom verified in evidence; TLS cert expiry after suspended
  auto-renewal; downstream dependency failure with retry
  amplification and a closed circuit breaker; AZ impairment with
  nodes NotReady in one zone, spare capacity in healthy zones; CPU
  throttling at a 500m limit driving a latency regression + critical
  SLO burn while db spans stay fast; bad v13 rollout with
  irreversible schema migration 0042 — legacy column dropped in the
  same release, totals written 100x too small, rollback unsafe
  because v12 queries the dropped column, forward-fix only; PVC
  99% full of rotated debug logs after retention was disabled,
  writes ENOSPC, purge past-retention verified logs + fix retention
  — never delete the PVC). Also
  serves synthetic `traces()` spans, `slo_window()` counts,
  `security_findings()` checks, `cost_findings()` idle/oversized
  findings, and `cloud_findings()` AZ/node posture. Every output is
  labeled synthetic.
- **PrometheusClient** — instant + range PromQL over the HTTP API.
- **KubernetesClient** — pods/events/logs, rollout restart (annotation
  patch), scale. Bearer token from `K8S_TOKEN` env, never logged, never in URLs.
- **Alertmanager / PagerDuty / Opsgenie / Sentry** webhook parsers →
  one normalized alert shape + fingerprint dedupe (only firing creates
  incidents; Sentry "unresolved" matched exactly, never by substring);
  Slack incoming-webhook notification payload/sender (https-only, URL
  never logged; approval stays in ReliabilityOS until signed interactive
  actions exist). **OpenTelemetry** OTLP/JSON log + trace parsers. OTel is the vendor-neutral standard;
  Datadog/Splunk/Elasticsearch/CloudWatch/Azure Monitor adapters come later
  behind the same interface.

All HTTP transports are injectable, so adapters are unit-tested without a
network. **Honesty note:** adapters are implemented against documented APIs
but unverified against live Prometheus/Kubernetes endpoints — the build VM
has no docker/kubectl/cluster. That verification is Milestone 2's first task.

## Policy engine (AUTHORIZE step)

| Mode | Behavior |
|---|---|
| Observe (default) | Analyze + report; execution refused |
| Recommend | Propose; blocked until explicit approval |
| Autonomous | Only allowlisted low-risk actions (default: `restart_pods`) |

Forbidden in all modes: delete namespace/PVC, terminate instance, drop
database. The AI cannot modify its own permissions or policy.

Evidence-driven guards approval cannot override, checked at both
proposal and execution time: (Dec 24) irreversible schema migration /
rollback unsafe blocks `rollback_deployment` (forward-fix
substituted), because the previous revision depends on schema the
migration removed; (Dec 25) sole-copy / unshipped / legal-hold /
audit-retention evidence blocks `purge_rotated_logs_and_fix_retention`
(`expand_pvc` substituted — headroom without destroying data).

## Persistence

SQLite (stdlib) for incidents (JSON documents) + append-only audit rows.
Chosen for zero-install M1; the `Store` interface is the swap point for
Postgres (+pgvector) at multi-tenant scale.

## Security model

Tenant isolation, RBAC/SSO, encrypted credentials, signed webhooks, rate
limiting, and sandboxed execution are designed-for but **not implemented in
M1** (single local user). Implemented now: secret redaction everywhere,
least-privilege action allowlists, audit attribution (agent/user/policy/
incident), input parsing with redaction, bounded execution deadlines.
Agents have no shell access and no unrestricted cloud permissions.

## Stack decision: stdlib now, scale-out later

Build VM has Python 3.12 only (no docker/kubectl/FastAPI/pytest), so M1 is
stdlib-only (dataclasses, urllib, http.server, sqlite3, unittest) — runs
anywhere, $0. Scale-out path when validation justifies it: FastAPI +
Pydantic backend, Postgres/pgvector + Redis, Next.js/React/TypeScript/
Tailwind frontend, LangGraph-or-equivalent orchestration behind the existing
agent interface, model-provider abstraction with token/cost tracking and
fallback, Docker/Kubernetes + Terraform deployment. Interfaces (provider,
agent, store, policy) were chosen so each swap is local.

## Marketplace readiness

Agent registry entries carry name/permissions/implemented status today;
the standardized marketplace manifest (id, version, I/O schema, required
integrations, pricing, reputation) is designed in the backlog and built only
after core-product validation, per the master prompt.
