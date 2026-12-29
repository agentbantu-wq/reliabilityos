# ReliabilityOS — Master Prompt Charter (condensed)

Condensed faithful summary of Shiva's Dec 18, 2026 master build prompt.
Aira is the company/studio; ReliabilityOS is the product.

## Vision

An AI-native Reliability Control Plane: autonomously detect, investigate,
diagnose, resolve, and prevent infrastructure incidents. Enterprise SaaS,
API-based agent execution, eventual third-party agent marketplace. Not a
monitoring dashboard with an LLM chatbot — agents are central.

The founding team operates autonomously as founder/CTO/Staff SRE/AI
engineer/full-stack/DevSecOps/PM/UX/QA-security/growth. Make routine
decisions independently; when blocked on credentials/permissions, build the
interface, document the blocker, continue. Never claim a feature works
unless implemented and tested.

## Core modules

- **A. Unified observability** — Prometheus, Grafana, OpenTelemetry
  (preferred vendor-neutral standard), Datadog, Splunk, Elasticsearch,
  CloudWatch, Azure Monitor, K8s events, logs, traces; adapter-based.
- **B. Autonomous incident investigation** — severity, affected services,
  logs/metrics/traces/K8s events/deployments, timeline, probable root
  causes with confidence, evidence for every conclusion, facts ≠ hypotheses,
  never invent telemetry.
- **C. Autonomous remediation** — restart pods, rollback, scale, runbooks;
  every action has risk class, preconditions, timeout, audit, rollback,
  verification. Modes: Observe (default) / Recommend / Autonomous
  (explicitly authorized only). Never destructive without authorization.
- **D. SLO & error-budget intelligence** — availability, latency, burn
  rate (fast/slow), forecasting, release risk.
- **E. Cost optimization** — AWS/Azure/GCP idle/oversized/unused findings,
  savings estimates; never auto-terminate.
- **F. Security & configuration** — exposed secrets, drift, IAM, insecure
  K8s, cert expiry, Terraform plan review; never expose secret values.
- **G. Incident command center** — incidents, timeline, RCA, evidence,
  investigation progress, remediation status, postmortem; Slack/Teams/
  PagerDuty integrations.

## Multi-agent architecture

14 agents: Orchestrator, Alert Intelligence, Log, Metrics, Tracing,
Kubernetes, Cloud, Deployment Correlation, RCA, Remediation, SLO, Cost,
Security, Postmortem. Explicit responsibilities, structured I/O, tool
permissions, timeouts, retries, confidence, audit, shared incident context.
Deterministic workflows for critical ops; LLMs for reasoning; bounded loops.

## Control plane

OBSERVE → DETECT → INVESTIGATE → DECIDE → AUTHORIZE → EXECUTE → VERIFY →
LEARN, explicit incident state machine, historical learning, AI never
silently modifies its own permissions.

## Stack (target) / security / marketplace

Python/FastAPI, Next.js/React/TypeScript/Tailwind, Postgres/pgvector,
Redis, LangGraph-or-equivalent, OTel/Prometheus/Grafana, Docker/K8s/
Terraform, REST/webhooks/OpenAPI, model-provider abstraction with cost
tracking + fallback. (M1 ships stdlib-only equivalents — see ARCHITECTURE.)
Security: tenant isolation, RBAC, SSO-ready, encrypted credentials, signed
webhooks, rate limiting, immutable audit, approval policies, sandboxed
execution, prompt-injection defenses, secret redaction, least privilege.
Marketplace: standardized agent manifest (id/version/schemas/permissions/
limits/pricing/reputation); build only after core validation.

## Execution priorities & definition of done

Do not spend the build on 14 agents first — the first commercially useful
milestone is **one working incident investigation loop**: inject
CrashLoopBackOff → retrieve metrics/events/logs → diagnose with evidence →
recommend safe action → execute approved action → verify health. Build
around OpenTelemetry + Kubernetes + Prometheus + provider-independent agents.

MVP done when: account + service registration, Prometheus ingestion, K8s
events, alert-triggered multi-agent investigation, log/metric/deployment
correlation, evidence-backed RCA, remediation recommendation + approved
execution + recovery verification, incident reports, SLO visibility, audit
logs, passing automated tests, documented deployment.

## Operating rules

No plan-only output, no mockups instead of software, no hardcoded sample
outputs as functionality, no untested integration claims, no core TODOs,
free/OSS first, minimize cost, docs + tests maintained, fix failures before
moving on, persistent backlog, commit milestones, never expose credentials,
never destructive actions without authorization, implemented vs planned
always distinguished. Report per milestone: implemented, tested, results,
incomplete, blockers, next actions, operating cost.
