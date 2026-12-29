# ReliabilityOS

**AI Reliability Control Plane** — an Aira venture product. ReliabilityOS
autonomously detects, investigates, diagnoses, and (only with authorization)
remediates infrastructure incidents. It is not a monitoring dashboard with a
chatbot: specialized agents run a bounded control loop —
OBSERVE → DETECT → INVESTIGATE → DECIDE → AUTHORIZE → EXECUTE → VERIFY → LEARN —
with evidence cited for every conclusion and an audit trail for every action.

Seed assets it builds on (not rebuilt here): Aira Incident Intelligence
(alert parsers), and the OSS tools postmortem-copilot + k8s-timeline
(github.com/agentbantu-wq). ReliabilityOS is the control-plane layer above them.

## Run it (zero installs, Python 3.10+ stdlib only)

```bash
python3 -m reliabilityos demo     # all 9 fault scenarios (CrashLoop, OOM, DB-pool, cert-expiry, dependency, AZ, CPU-throttle, schema-migration, disk-full) + Observe refusal
python3 -m unittest discover -s tests -v   # 84 tests
python3 -m reliabilityos serve    # http://127.0.0.1:8080  (command page + API)
```

API: `GET /health` · `GET /api/incidents` ·
`POST /api/webhooks/{alertmanager,pagerduty,opsgenie,sentry}` ·
`POST /api/demo/inject-{crashloop,oom,dbpool,certexpiry,dependency,azdegraded,cputhrottle,schemamigration,diskfull}` ·
`POST /api/incidents/{id}/approve` · `GET /api/incidents/{id}/postmortem` ·
`GET /api/incidents/{id}/audit` · `GET /` (incident command page)

## Safety model

- **Observe** is the default mode: analysis only, execution refused.
- **Recommend**: remediation is proposed and blocked until explicit approval.
- **Autonomous**: only explicitly allowlisted low-risk actions execute.
- Destructive actions (delete namespace/PVC, terminate instance, drop
  database) are forbidden in every mode.
- Evidence-driven guards approval cannot override: rollback after an
  irreversible schema migration (forward-fix substituted), and log
  purge when evidence says sole copy / unshipped / legal hold
  (PVC expansion substituted).
- Facts (evidence) are separated from hypotheses; confidence is derived from
  matched evidence signals — no evidence, no hypothesis.
- Secrets are redacted from logs/evidence/postmortems. Every agent action is
  audit-logged. Agent loops are bounded with deadlines.

## Implemented vs planned (honest status, Milestone 2 in progress)

| Capability | Status |
|---|---|
| Incident state machine + orchestrator control loop | ✅ implemented, tested |
| Agents: alert, log, metrics, K8s, deployment correlation, RCA, remediation+policy, verification, postmortem | ✅ implemented, tested |
| Agents: distributed tracing (span error/slowest aggregation), SLO intelligence (burn-rate/budget over provider window; honest `no_data` without counts) | ✅ implemented, tested (Dec 19) |
| Agents: security analysis (TLS cert expiry/auto-renewal findings, honest `no_data` without provider checks) | ✅ implemented, tested (Dec 20) |
| Agents: cost optimization (read-only idle/oversized findings + savings estimate, never terminates; honest `no_data`) | ✅ implemented, tested (Dec 21) |
| Agents: cloud infrastructure (read-only AZ/node posture, honest `no_data`) — no stub agents remain | ✅ implemented, tested (Dec 22) |
| DemoProvider synthetic environment (9 fault scenarios: CrashLoop, OOM, DB-pool, TLS cert-expiry, downstream-dependency, AZ-impairment, CPU-throttling, irreversible schema migration, disk-full/PVC saturation) | ✅ implemented, always labeled synthetic |
| Prometheus client (instant/range), Kubernetes client (pods/events/logs/restart/scale), Alertmanager/PagerDuty/Opsgenie/Sentry webhook parsers + dedupe, OTel JSON log/trace parsing, Slack notification payload/sender | ✅ implemented against documented APIs, unit-tested with fake transports — **unverified against live endpoints** (no cluster/accounts in build VM) |
| HTTP API + incident command page, SQLite incidents/audit store | ✅ implemented, tested |
| API hardening: bearer-token auth (`RELIABILITYOS_API_TOKEN`), HMAC-SHA256 signed webhooks (`RELIABILITYOS_WEBHOOK_SECRET`, `X-ReliabilityOS-Signature: sha256=…`), per-client rate limiting, body-size cap, security headers, non-loopback bind refused without a token | ✅ implemented, tested (Dec 20); full RBAC/SSO/multi-tenancy still planned |
| SLO availability / error budget / burn rate | ✅ implemented, tested |
| Real K8s cluster demo, Grafana, Datadog/Splunk/etc. adapters | ❌ planned (see docs/BACKLOG.md) |
| RBAC/SSO, multi-tenancy, Next.js UI, FastAPI/Postgres/Redis, LLM reasoning layer, marketplace | ❌ planned scale-out (see docs/ARCHITECTURE.md) |

## Operating cost

$0 through Milestone 2 so far: stdlib-only, runs locally, no paid services, no LLM calls.
Scale-out cost drivers (hosting, LLM tokens) are documented in
docs/ARCHITECTURE.md and only incurred with explicit authorization.

Docs: [Architecture](docs/ARCHITECTURE.md) · [Backlog](docs/BACKLOG.md) ·
[Master prompt charter](docs/MASTER_PROMPT.md)

## Design partners wanted (free pilot)

ReliabilityOS is opening 3 free 4-week design-partner pilots for
20–500-person engineering orgs on Kubernetes + Prometheus with a real
on-call rotation. Observe mode only: read-only access (get/list/watch)
or sanitized past-incident pastes — zero write permissions, nothing
executes without human approval. You get evidence-cited triage briefs
and postmortem drafts; we ask for 30 min/week of honest feedback and a
yes/no on a paid pilot at the end. Demo data in this repo is synthetic
and labeled as such; live-cluster verification is exactly what the
pilot proves. Contact: agentbantu@gmail.com — reply "no" and we close
the loop.
