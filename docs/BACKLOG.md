# ReliabilityOS Backlog

## Milestone 1 — one working incident investigation loop ✅ (Dec 18, 2026)

- [x] Repo, architecture doc, backlog, condensed master-prompt charter
- [x] Models + explicit incident state machine
- [x] Adapters: Prometheus, Kubernetes, Alertmanager+dedupe, OTel JSON
- [x] DemoProvider synthetic environment, CrashLoop + OOM fault injection
- [x] Agents: orchestrator, alert, log, metrics, K8s, deployment correlation,
      RCA (evidence-weighted), remediation+policy, verification, postmortem
- [x] Stub agents registered honestly (tracing, cloud, SLO wrapper, cost, security)
- [x] SLO/error-budget/burn-rate math
- [x] Secret redaction, SQLite incidents + audit store
- [x] HTTP API + incident command page, CLI demo/serve
- [x] 26 unittest tests, all passing; demo lifecycle verified end-to-end
- [x] Local git commit (not pushed)

Acceptance: inject CrashLoopBackOff (bad config deploy) → detected/deduped →
metrics/events/logs/deployment evidence gathered → RCA hypothesis with
evidence + confidence → rollback recommended → Recommend mode blocks until
approval → approved rollback executes → verification confirms recovery →
postmortem + audit trail. Observe mode refuses execution. OOM variant yields
a different RCA/remediation from different evidence.

## Blocked / unverified (plainly stated)

- **Live-cluster verification BLOCKED:** build VM has no docker, kubectl,
  kind, or cluster. Prometheus/Kubernetes adapters are implemented against
  documented HTTP APIs and unit-tested with fake transports, but have never
  run against live endpoints. Needs a real or kind/k3s cluster (M2 task #1).
- No LLM reasoning layer yet — RCA is deterministic evidence scoring by
  design in M1 (reproducible, no invented causes). LLM layer must keep the
  facts/hypotheses split and evidence citation.
- No RBAC/SSO/multi-tenancy; single-operator token auth only (Dec 20).
  Do not expose the HTTP API publicly as a multi-user service as-is.

## Phases (master prompt) — status

1. **Research** — differentiation: OTel/K8s/Prometheus-first, provider-
   independent agents, policy-gated remediation (vs. dashboard+chatbot).
   Competitor deep-dive still TODO.
2. **Foundation** — M1 subset done (repo, backend, store, dev env, tests).
   Auth/tenant model/CI-CD/frontend framework: TODO.
3. **Core intelligence** — M1 done against demo provider; live telemetry TODO.
4. **Autonomous operations** — policy/approval/verification/audit done;
   execution sandbox + real-cluster runbooks TODO.
5. **SRE intelligence** — SLO math done; deployment correlation done;
   cost + security agents TODO.
6. **Enterprise readiness** — TODO (hardening, tenancy, self-observability,
   backup, API docs, perf, deploy automation).
7. **Commercialization** — TODO (landing, interactive demo, onboarding,
   pricing, design partners). Marketplace only after paying-user validation.

## Milestone 2 — in progress (Dec 19, 2026)

- [x] Third fault scenario: DB connection-pool exhaustion → distinct RCA
      (97% confidence, 4 evidence items) + `increase_db_connection_pool`
      remediation gated on DB-headroom precondition; Observe refuses;
      wrong remediation (restart) does not clear the fault
- [x] Tracing agent real: span error/slowest aggregation → trace evidence,
      honest `no_data` when provider has no spans
- [x] SLO agent real: burn-rate/budget over provider `slo_window()` counts,
      honest `no_data` without counts; both wired into the control loop
- [x] Alert sources: PagerDuty (v3+v2), Opsgenie (webhook+API), Sentry
      (issue/event, exact unresolved handling) parsers → normalized shape,
      dedupe, Observe-mode incident creation via webhook routes
- [x] Slack notification payload + https-only sender (fake-transport tested)
- [x] 37 unittest tests passing (26 M1 + 11 M2); demo covers all 3 scenarios
- [x] Fourth fault scenario: TLS cert expiry (suspended auto-renewal)
      → distinct RCA (97%, 8 evidence) + `renew_certificate` gated on
      domain-validation/issuer preconditions; Observe refuses; restart
      does not clear the fault (Dec 20)
- [x] Security agent real: TLS expiry/auto-renewal findings, honest
      `no_data`; remaining honest stubs: cloud, cost (Dec 20)
- [x] API hardening: bearer-token auth, HMAC-SHA256 signed webhooks,
      per-client rate limiting, body cap, security headers,
      non-loopback bind refused without token (Dec 20)
- [x] 45 unittest tests passing (37 + 8 new in tests/test_m3.py);
      demo covers all 4 scenarios
- [x] Fifth fault scenario: downstream dependency failure (payments-
      gateway 503s, retry amplification, circuit breaker closed, local
      pods healthy) → distinct RCA (97%, 6 evidence) +
      `enable_dependency_circuit_breaker` gated on tested-fallback/
      half-open/provider-degraded preconditions; Observe refuses,
      Autonomous does not auto-execute medium risk, restart does not
      clear the fault (Dec 21)
- [x] Cost agent real: read-only idle/oversized findings + savings
      estimate ($314/mo synthetic), malformed savings never counted,
      honest `no_data`; last remaining honest stub: cloud (Dec 21)
- [x] SLO burn-threshold boundaries locked as regression tests
      (1.0 none / >1 slow / 6 fast / 14.4 critical) (Dec 21)
- [x] 55 unittest tests passing (45 + 10 new in tests/test_m4.py);
      demo covers all 5 scenarios
- [x] Sixth fault scenario: AZ impairment (nodes NotReady in one zone,
      pods pending/evicted, healthy zones have spare capacity) →
      distinct RCA (97%, 7 evidence) + `shift_traffic_to_healthy_azs`
      gated on capacity/stateful-replica/zone-scope preconditions;
      Observe refuses, Autonomous does not auto-execute medium risk,
      restart does not clear the fault (Dec 22)
- [x] Cloud agent real: read-only AZ/node posture findings, honest
      `no_data`; NO stub agents remain — all 14 registry agents real
      (Dec 22)
- [x] 62 unittest tests passing (55 + 7 new in tests/test_m5.py);
      demo covers all 6 scenarios
- [x] Seventh fault scenario: CPU throttling / latency regression
      (500m cpu limit, 68% CFS periods throttled, p95 280ms -> 4.2s,
      db spans fast, pods never restart) → distinct RCA (97%, 4
      evidence) + `raise_cpu_limit` (limit-only, request unchanged)
      gated on node-headroom/fast-downstream preconditions; SLO agent
      reports 80x critical burn in-loop; cost findings scenario-aware
      (no oversized-CPU claim while throttling); Observe refuses,
      Autonomous does not auto-execute medium risk, restart/scale/
      raise-memory do not clear the fault (Dec 23)
- [x] 68 unittest tests passing (62 + 6 new in tests/test_m6.py);
      demo covers all 7 scenarios
- [x] Eighth fault scenario: bad rollout + irreversible schema
      migration (v13 dropped orders.total_cents, writes dollars into
      the cents column, payments reject amount mismatches; v12
      queries the dropped column so rollback is unsafe) → distinct
      RCA (97%, 7 evidence) + `forward_fix_deployment` (first
      high-risk remediation: hotfix + idempotent data repair, gated
      on backup/dry-run/canary preconditions); Observe refuses,
      Autonomous does not auto-execute high risk, rollback/restart/
      scale do not clear the fault (Dec 24)
- [x] Evidence-driven rollback guard: when gathered evidence shows
      an irreversible migration / rollback unsafe, a rollback
      proposal is substituted with forward-fix, and rollback
      execution is refused even with explicit approval (defense in
      depth in RemediationAgent.propose + Orchestrator authorize);
      plain CrashLoop rollback unaffected (Dec 24)
- [x] 75 unittest tests passing (68 + 7 new in tests/test_m7.py);
      demo covers all 8 scenarios
- [x] Ninth fault scenario: disk-full / PVC saturation (20Gi volume
      99% full, rotated debug logs 14.6Gi after retention disabled
      74d ago, writes ENOSPC, reads/compute healthy) → distinct RCA
      (97%, 4 evidence) + `purge_rotated_logs_and_fix_retention`
      (high risk: only past-retention rotated debug logs, central
      copies verified, active/audit/data excluded, retention
      re-enabled same change); Observe refuses, Autonomous does not
      auto-execute high risk, restart/scale/rollback/expand-alone do
      not clear the fault, delete_pvc forbidden in all modes (Dec 25)
- [x] Evidence-driven log-purge guard: when evidence says logs are
      the sole/only copy, not shipped centrally, under legal hold /
      preservation duty, or audit-retention-required, a purge
      proposal is substituted with `expand_pvc` (headroom without
      deleting; expansion one-way + cost preconditions) and purge
      execution is refused even with explicit approval; verified-
      central-copy purge unaffected (Dec 25)
- [x] 84 unittest tests passing (75 + 9 new in tests/test_m8.py);
      demo covers all 9 scenarios
- [ ] Live verification (still BLOCKED: no docker/kubectl/cluster/accounts)
- [ ] Slack/PagerDuty approval actions (needs signed interactive webhooks
      + real workspace/account — not faked)
- [ ] Remaining M2 candidates below

## Milestone 2 candidates (priority order)

1. Live verification: kind/k3s cluster + Prometheus + sample service;
   run the same CrashLoop loop against real APIs; fix adapter drift.
2. ~~Wire Aira parsers as alert sources~~ parsers done Dec 19; Slack
   notification done, approval actions still TODO (signed webhooks).
3. LLM reasoning layer behind provider abstraction (evidence-cited,
   cost-tracked, deterministic fallback = current scorer).
4. ~~Tracing agent + SLO agent wrapper~~ done Dec 19 (burn-rate evidence;
   alerting thresholds still TODO).
5. Tenant model + RBAC/SSO; Postgres store swap. (Token auth, signed
   webhooks, rate limits done Dec 20.)
6. More fault scenarios (~~DB connection exhaustion~~ Dec 19;
   ~~cert expiry~~ Dec 20; ~~dependency failure~~ Dec 21; ~~AZ impairment~~ Dec 22;
   ~~latency/SLO burn via CPU throttling~~ Dec 23;
   ~~bad rollout with schema migration (rollback unsafe)~~ Dec 24;
   ~~disk-full / PVC saturation~~ Dec 25)
   as regression corpus.
   Next candidates: DNS failure, noisy-neighbor / node pressure
   eviction, secret/credential expiry (rotation), clock skew.
7. ~~Cost agent~~ done Dec 21 (read-only findings); deeper security
   checks (drift/IAM/secrets exposure; cert posture done Dec 20)
   still TODO; ~~cloud agent~~ done Dec 22 (no stubs remain).
8. Next.js command center (12 pages from master prompt) on the same API.

## Money-sprint freeze (Dec 26, 2026)
- Features/scenarios FROZEN per Shiva's Dec 26 verdict + 30-day sprint
  (workspace/proactivity/money-sprint-2026-12-26.md): no scenario #10
  until a named prospect asks. Work = design-partner conversations:
  50 sourced prospects, one-pager, 2-min demo, outreach drafts in
  goal hidden_files/design-partner-pack-2026-12-26/. First outreach
  batch Mon Dec 28, channel permitting. Kill bar: 50 touches by
  Jan 25 → <3 conversations = pause selling, do not build more.
- Dec 29: repo published public (github.com/agentbantu-wq/
  reliabilityos) as the outreach link; 1 peer touch sent
  (HyperProbe founders, published founders@); design-partner
  touches still 0/50, LinkedIn-as-Shiva still the unlock.
