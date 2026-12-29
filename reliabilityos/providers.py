"""Provider interface + DemoProvider (deterministic synthetic environment).

Every provider exposes the same surface the agents consume, so the demo,
a real Prometheus/Kubernetes deployment, and future vendor adapters are
interchangeable. DemoProvider output is ALWAYS labeled synthetic.
"""
from __future__ import annotations

from typing import Protocol

from .models import Evidence, RemediationAction
from .redaction import redact


class Provider(Protocol):
    synthetic: bool

    def metrics(self, service: str) -> list[Evidence]: ...
    def logs(self, service: str) -> list[Evidence]: ...
    def k8s_events(self, service: str) -> list[Evidence]: ...
    def deployments(self, service: str) -> list[Evidence]: ...
    def health(self, service: str) -> dict: ...
    def execute(self, action: RemediationAction) -> dict: ...


class DemoProvider:
    """Synthetic cluster with injectable faults. Deterministic, no network.

    Scenarios:
      crashloop — deploy v2 introduced an invalid config env var; pods
                  CrashLoopBackOff. Correct remediation: rollback_deployment.
      oom       — memory limit too low for current load; pods OOMKilled.
                  Correct remediation: raise_memory_limit.
      dbpool    — DB connection pool (20/pod) exhausted after traffic
                  growth; DB server itself has headroom. Correct
                  remediation: increase_db_connection_pool.
      certexpiry— ingress TLS certificate expired after auto-renewal was
                  suspended and never re-enabled; pods are healthy but
                  clients fail the TLS handshake. Correct remediation:
                  renew_certificate.
      dependency— downstream payments-gateway failing (503s/timeouts);
                  local pods healthy, retries amplifying load, circuit
                  breaker still closed. Correct remediation:
                  enable_dependency_circuit_breaker.
      azdegraded— one availability zone impaired: nodes NotReady,
                  pods pending/evicted there, healthy AZs have spare
                  capacity. Correct remediation:
                  shift_traffic_to_healthy_azs.
      cputhrottle— cpu limit (500m) too low for current traffic: CFS
                  throttling drives a p95 latency regression and fast
                  SLO burn while db/external spans stay fast and pods
                  never restart. Correct remediation: raise_cpu_limit.
      schemamigration— v13 rollout ran irreversible schema migration
                  0042 (renamed/dropped orders.total_cents, contract
                  phase in the same release) and v13 writes totals in
                  dollars into the cents column, so payments reject
                  amount mismatches. Rollback is UNSAFE: v12 queries
                  the dropped column. Correct remediation:
                  forward_fix_deployment (hotfix + data repair).
      diskfull  — PVC 99% full: rotated debug logs (14.6Gi of 20Gi)
                  accumulated after log retention was disabled, so
                  writes fail ENOSPC while reads stay up. Rotated
                  logs are verified in the central log store and past
                  the 30d retention window. Correct remediation:
                  purge_rotated_logs_and_fix_retention (never delete
                  the PVC / active / audit logs; expansion alone
                  only delays refill while retention stays broken).
    """

    synthetic = True

    def __init__(self, scenario: str = "crashloop", service: str = "checkout-api"):
        if scenario not in ("crashloop", "oom", "dbpool", "certexpiry",
                            "dependency", "azdegraded", "cputhrottle",
                            "schemamigration", "diskfull"):
            raise ValueError(f"unknown scenario {scenario!r}")
        self.scenario = scenario
        self.service = service
        self.faulty = True
        self.version = {"crashloop": "v2", "oom": "v7", "dbpool": "v11",
                        "certexpiry": "v5", "dependency": "v9",
                        "azdegraded": "v9", "cputhrottle": "v12",
                        "schemamigration": "v13",
                        "diskfull": "v14"}[scenario]
        self.restarts = {"crashloop": 14, "oom": 6, "dbpool": 0,
                         "certexpiry": 0, "dependency": 0,
                         "azdegraded": 0, "cputhrottle": 0,
                         "schemamigration": 0, "diskfull": 0}[scenario]
        self.executed: list[str] = []

    def _ev(self, kind: str, source: str, summary: str, detail: str = "") -> Evidence:
        return Evidence(kind=kind, source=source, summary=summary,
                        detail=redact(detail), synthetic=True)

    def metrics(self, service: str) -> list[Evidence]:
        if not self.faulty:
            return [self._ev("metric", "demo-prometheus",
                             f"kube_pod_container_status_restarts_total flat at {self.restarts}",
                             "no new restarts in last 5m"),
                    self._ev("metric", "demo-prometheus",
                             "http 5xx error rate 0.1%", "within SLO")]
        if self.scenario == "crashloop":
            return [
                self._ev("metric", "demo-prometheus",
                         f"kube_pod_container_status_restarts_total={self.restarts} and rising",
                         "restart rate 2.1/min over 10m"),
                self._ev("metric", "demo-prometheus",
                         "http 5xx error rate 38%", "burn rate 380x at 99.9% SLO"),
                self._ev("metric", "demo-prometheus",
                         "container memory usage 41% of limit", "no memory pressure"),
            ]
        if self.scenario == "certexpiry":
            return [
                self._ev("metric", "demo-prometheus",
                         "tls handshake failures 61% of connection attempts",
                         "clients abort during TLS handshake; application "
                         "5xx rate is low because requests never arrive"),
                self._ev("metric", "demo-prometheus",
                         "ingress certificate notAfter was 2h ago "
                         "(certificate has expired)",
                         "blackbox probe: x509 certificate has expired; "
                         "days_until_expiry=-0.08"),
                self._ev("metric", "demo-prometheus",
                         "pod cpu 18%, memory 34% of limit, restarts flat at 0",
                         "workload itself is healthy; failure is at the "
                         "TLS edge, not the pods"),
            ]
        if self.scenario == "dependency":
            return [
                self._ev("metric", "demo-prometheus",
                         "downstream dependency payments-gateway error "
                         "rate 92% (HTTP 503 from dependency)",
                         "dependency latency p95 8.4s, most calls timing "
                         "out; local request queue growing"),
                self._ev("metric", "demo-prometheus",
                         "circuit breaker for payments-gateway is closed; "
                         "retry amplification 3.8x upstream request volume",
                         "every checkout retries the failing dependency "
                         "3 times with no load shedding"),
                self._ev("metric", "demo-prometheus",
                         "checkout-api pods healthy: cpu 22%, memory 38% "
                         "of limit, restarts flat at 0",
                         "failure is downstream, not local compute"),
            ]
        if self.scenario == "azdegraded":
            return [
                self._ev("metric", "demo-prometheus",
                         "availability zone us-east-1a impaired: "
                         "3 of 6 nodes NotReady, node heartbeat lost",
                         "cloud provider status: AZ impairment since "
                         "18m ago; other zones reporting normal"),
                self._ev("metric", "demo-prometheus",
                         "pods pending 9, evicted 4 in impaired zone; "
                         "p95 latency 3.9s, http error rate 19%",
                         "surviving replicas in healthy zones saturated "
                         "by shifted load"),
                self._ev("metric", "demo-prometheus",
                         "healthy zones us-east-1b/1c spare capacity "
                         "41% cpu, 38% memory",
                         "capacity headroom exists to absorb the "
                         "impaired zone's replicas"),
            ]
        if self.scenario == "cputhrottle":
            return [
                self._ev("metric", "demo-prometheus",
                         "cpu throttling: 68% of CFS periods throttled, "
                         "throttled time 41s/min at the 500m cpu limit",
                         "container cpu usage pinned at its cpu limit; "
                         "throttled periods rising since the traffic "
                         "peak; nodes 57% cpu idle"),
                self._ev("metric", "demo-prometheus",
                         "p95 latency regression: 280ms -> 4.2s, http "
                         "error rate 8% (gateway timeouts)",
                         "latency regression onset matches the traffic "
                         "peak, not a deployment; SLO error budget "
                         "burning fast"),
                self._ev("metric", "demo-prometheus",
                         "memory 44% of limit, restarts flat at 0, "
                         "db query p95 38ms",
                         "no memory pressure and database calls are "
                         "fast; request time is spent waiting for cpu "
                         "quota, not on I/O"),
            ]
        if self.scenario == "schemamigration":
            return [
                self._ev("metric", "demo-prometheus",
                         "http 5xx error rate 27% since the v13 rollout "
                         "22m ago, concentrated on POST /checkout writes; "
                         "reads unaffected",
                         "error onset 1m after v13 rollout started; "
                         "payment amount mismatch rejections dominate"),
                self._ev("metric", "demo-prometheus",
                         "orders.total_minor values written since v13 are "
                         "100x too small (dollars written into a cents "
                         "column); 1,184 rows affected",
                         "pre-v13 rows converted correctly by migration "
                         "0042; only v13 application writes are wrong"),
                self._ev("metric", "demo-prometheus",
                         "pods healthy: cpu 24%, memory 41% of limit, "
                         "restarts flat at 0; db cpu 31%, connections "
                         "normal",
                         "process and database are up; this is a data/"
                         "logic fault in the new revision, not capacity"),
            ]
        if self.scenario == "diskfull":
            return [
                self._ev("metric", "demo-prometheus",
                         "persistentvolumeclaim data-checkout-api-0 "
                         "volume 99% full (19.8Gi of 20Gi); inode usage "
                         "only 12%",
                         "disk saturation is bytes, not inodes; "
                         "projected full in under 1h at current growth"),
                self._ev("metric", "demo-prometheus",
                         "rotated debug logs occupy 14.6Gi of the volume; "
                         "application data 3.1Gi, active log 0.4Gi, "
                         "audit log on a separate volume at 31%",
                         "oldest rotated debug log is 74d old; central "
                         "log store copies verified by count and "
                         "checksum for every rotated file past 30d"),
                self._ev("metric", "demo-prometheus",
                         "http 5xx error rate 34% on writes, reads "
                         "unaffected; pods cpu 21%, memory 39% of limit, "
                         "restarts flat at 0",
                         "write path fails on storage, compute is "
                         "healthy"),
            ]
        if self.scenario == "dbpool":
            return [
                self._ev("metric", "demo-prometheus",
                         "db connection pool exhausted: 20/20 active per pod, "
                         "pool wait queue 47 requests",
                         "pool wait p95 4.8s; idle connections 0"),
                self._ev("metric", "demo-prometheus",
                         "db server active connections 60 of 500 max_connections",
                         "database server has connection headroom; pool is the bottleneck"),
                self._ev("metric", "demo-prometheus",
                         "http error rate 24%, p95 latency 5.2s",
                         "requests timing out waiting for a pooled connection; "
                         "pod restarts flat at 0"),
            ]
        return [
            self._ev("metric", "demo-prometheus",
                     "container memory working set 99% of 512Mi limit",
                     "memory usage climbed from 62% to 99% over 40m"),
            self._ev("metric", "demo-prometheus",
                     f"kube_pod_container_status_restarts_total={self.restarts} and rising",
                     "restart rate 0.6/min over 10m"),
            self._ev("metric", "demo-prometheus",
                     "http 5xx error rate 12%", "partial availability loss"),
        ]

    def logs(self, service: str) -> list[Evidence]:
        if not self.faulty:
            return [self._ev("log", "demo-k8s-logs",
                             "service started cleanly, health checks passing",
                             f"version={self.version} config validated")]
        if self.scenario == "crashloop":
            return [self._ev(
                "log", "demo-k8s-logs",
                "FATAL invalid configuration: PAYMENT_TIMEOUT_MS='30s' is not an integer",
                "process exits code 1 during config load; token=demo-secret-value "
                "present in env dump")]
        if self.scenario == "certexpiry":
            return [self._ev(
                "log", "demo-ingress-logs",
                "TLS handshake error: x509: certificate has expired or is "
                "not yet valid",
                "ingress presents the expired certificate on every "
                "handshake; no private key material in logs")]
        if self.scenario == "dependency":
            return [self._ev(
                "log", "demo-k8s-logs",
                "ERROR downstream dependency payments-gateway returned "
                "503 after 3 retries; degraded fallback not engaged",
                "no local exception before the dependency call; "
                "dependency request ids present, auth accepted")]
        if self.scenario == "azdegraded":
            return [self._ev(
                "log", "demo-k8s-logs",
                "WARN upstream timeouts concentrated on endpoints "
                "in impaired availability zone us-east-1a",
                "endpoints in healthy zones answering normally; "
                "no application exception in surviving pods")]
        if self.scenario == "cputhrottle":
            return [self._ev(
                "log", "demo-k8s-logs",
                "WARN request deadline exceeded after 4000ms in "
                "cpu-bound pricing calculation",
                "no exception before the timeout; gc pause p95 12ms "
                "(not gc-bound); handler is runnable but starved of "
                "cpu quota")]
        if self.scenario == "schemamigration":
            return [self._ev(
                "log", "demo-k8s-logs",
                "ERROR payment provider rejected authorize: amount "
                "mismatch (order total_minor=4999 expected, charged 49)",
                "v13 writes total_minor in dollars, not cents; no "
                "exception in db layer, migration 0042 itself applied "
                "cleanly")]
        if self.scenario == "diskfull":
            return [self._ev(
                "log", "demo-k8s-logs",
                "ERROR write failed: no space left on device "
                "(ENOSPC) appending order journal",
                "log retention job last succeeded 74d ago; rotated "
                "debug logs were never compressed or deleted after "
                "the retention config was disabled")]
        if self.scenario == "dbpool":
            return [self._ev(
                "log", "demo-k8s-logs",
                "ERROR timeout acquiring connection from pool after 5000ms "
                "(pool size 20, active 20, waiting 47)",
                "no connection leaks detected: all checked-out connections "
                "returned within 2s once acquired")]
        return [self._ev(
            "log", "demo-k8s-logs",
            "java.lang.OutOfMemoryError: Java heap space",
            "heap dump triggered; GC overhead limit exceeded before kill")]

    def k8s_events(self, service: str) -> list[Evidence]:
        if not self.faulty:
            return [self._ev("k8s_event", "demo-kubernetes",
                             "Deployment rollout complete, all replicas available")]
        if self.scenario == "crashloop":
            return [
                self._ev("k8s_event", "demo-kubernetes",
                         "Warning BackOff: Back-off restarting failed container "
                         f"{service} (CrashLoopBackOff)"),
                self._ev("k8s_event", "demo-kubernetes",
                         "Warning Unhealthy: readiness probe failed (connection refused)"),
            ]
        if self.scenario == "certexpiry":
            return [
                self._ev("k8s_event", "demo-kubernetes",
                         "Normal: all replicas available, readiness probes "
                         "passing, no pod restarts in last 24h"),
                self._ev("k8s_event", "demo-kubernetes",
                         "Warning: certificate auto-renewal CronJob is "
                         "suspended (suspend=true) since the ingress "
                         "migration 30d ago"),
            ]
        if self.scenario == "dependency":
            return [
                self._ev("k8s_event", "demo-kubernetes",
                         "Normal: all replicas available, readiness "
                         "probes passing, no pod restarts in last 24h"),
                self._ev("k8s_event", "demo-kubernetes",
                         "Warning: egress latency to payments-gateway "
                         "p95 8.4s; no local network policy change"),
            ]
        if self.scenario == "azdegraded":
            return [
                self._ev("k8s_event", "demo-kubernetes",
                         "Warning NodeNotReady: 3 nodes in availability "
                         "zone us-east-1a stopped posting status"),
                self._ev("k8s_event", "demo-kubernetes",
                         "Warning FailedScheduling: 9 pods pending, "
                         "insufficient capacity in impaired zone; "
                         "healthy zones schedulable"),
            ]
        if self.scenario == "cputhrottle":
            return [
                self._ev("k8s_event", "demo-kubernetes",
                         "Normal: all replicas available, readiness "
                         "probes passing, no pod restarts in last 24h"),
                self._ev("k8s_event", "demo-kubernetes",
                         "Normal: nodes 57% cpu idle; cpu limit 500m "
                         "equals the cpu request on every replica"),
            ]
        if self.scenario == "schemamigration":
            return [
                self._ev("k8s_event", "demo-kubernetes",
                         "Normal: v13 rollout complete, all replicas "
                         "available, readiness probes passing, no pod "
                         "restarts"),
                self._ev("k8s_event", "demo-kubernetes",
                         "Normal: migration Job 0042 completed; "
                         "irreversible schema migration (no down "
                         "migration) dropped orders.total_cents"),
            ]
        if self.scenario == "diskfull":
            return [
                self._ev("k8s_event", "demo-kubernetes",
                         "Warning VolumeCapacity: persistentvolumeclaim "
                         "data-checkout-api-0 at 99% capacity; "
                         "StorageClass allows volume expansion"),
                self._ev("k8s_event", "demo-kubernetes",
                         "Normal: all replicas available, readiness "
                         "probes passing, no pod restarts; node disk "
                         "pressure absent (volume-scoped, not node)"),
            ]
        if self.scenario == "dbpool":
            return [
                self._ev("k8s_event", "demo-kubernetes",
                         "Normal: all replicas available, readiness probes passing, "
                         "no pod restarts in last 1h"),
                self._ev("k8s_event", "demo-kubernetes",
                         "Warning: HPA at max replicas (6) on CPU; latency is "
                         "pool-wait bound, not CPU bound"),
            ]
        return [
            self._ev("k8s_event", "demo-kubernetes",
                     "Warning OOMKilling: container exceeded memory limit 512Mi (OOMKilled, exit 137)"),
            self._ev("k8s_event", "demo-kubernetes",
                     "Warning BackOff: Back-off restarting failed container "
                     f"{service}"),
        ]

    def deployments(self, service: str) -> list[Evidence]:
        if self.scenario == "crashloop":
            return [
                self._ev("deployment", "demo-kubernetes",
                         f"deployment {service} v1 -> v2 rolled out 12m ago",
                         "v2 changed env PAYMENT_TIMEOUT_MS from '30000' to '30s'"),
                self._ev("deployment", "demo-kubernetes",
                         "first CrashLoopBackOff event 1m after v2 rollout started"),
            ]
        if self.scenario == "certexpiry":
            return [self._ev("deployment", "demo-kubernetes",
                             f"no deployment of {service} in last 24h "
                             f"(still {self.version})",
                             "TLS certificate issued 90d ago; auto-renewal "
                             "was suspended 30d ago during the ingress "
                             "migration and never re-enabled")]
        if self.scenario == "dependency":
            return [self._ev("deployment", "demo-kubernetes",
                             f"no deployment of {service} in last 24h "
                             f"(still {self.version})",
                             "payments-gateway provider status degraded "
                             "since 42m ago; failure onset matches "
                             "provider degradation, not a local change")]
        if self.scenario == "azdegraded":
            return [self._ev("deployment", "demo-kubernetes",
                             f"no deployment of {service} in last 24h "
                             f"(still {self.version})",
                             "failure onset matches the cloud provider "
                             "AZ impairment notice, not a local change")]
        if self.scenario == "cputhrottle":
            return [self._ev("deployment", "demo-kubernetes",
                             f"no deployment of {service} in last 24h "
                             f"(still {self.version})",
                             "traffic grew 1.9x week over week; cpu "
                             "limit unchanged at 500m since v8 while "
                             "per-request cpu cost is unchanged")]
        if self.scenario == "schemamigration":
            return [
                self._ev("deployment", "demo-kubernetes",
                         f"deployment {service} v12 -> v13 rolled out "
                         "22m ago with irreversible schema migration "
                         "0042 (orders.total_cents renamed to "
                         "total_minor, legacy column dropped, contract "
                         "phase in the same release)",
                         "expand-contract was not followed: no dual-"
                         "write window, no down migration exists"),
                self._ev("deployment", "demo-kubernetes",
                         "rollback unsafe: v12 queries the dropped "
                         "orders.total_cents column, so rolling back "
                         "would fail every order query; first amount "
                         "mismatch errors 1m after v13 rollout started"),
            ]
        if self.scenario == "diskfull":
            return [self._ev("deployment", "demo-kubernetes",
                             f"no deployment of {service} in last 24h "
                             f"(still {self.version})",
                             "log retention was disabled 74d ago during "
                             "a debug-logging change and never "
                             "re-enabled; retention policy permits "
                             "deleting rotated debug logs after 30d "
                             "once central copies are verified")]
        if self.scenario == "dbpool":
            return [self._ev("deployment", "demo-kubernetes",
                             f"no deployment of {service} in last 24h (still {self.version})",
                             "traffic grew 3.1x week over week; pool size "
                             "unchanged at 20 per pod since v9")]
        return [self._ev("deployment", "demo-kubernetes",
                         f"no deployment of {service} in last 24h (still {self.version})",
                         "traffic grew 2.3x week over week")]

    _ERROR_RATES = {"crashloop": 0.38, "oom": 0.12, "dbpool": 0.24,
                    "certexpiry": 0.61, "dependency": 0.31,
                    "azdegraded": 0.19, "cputhrottle": 0.08,
                    "schemamigration": 0.27, "diskfull": 0.34}

    def health(self, service: str) -> dict:
        if self.faulty:
            return {"healthy": False,
                    "restarts_rising": self.scenario in ("crashloop", "oom"),
                    "error_rate": self._ERROR_RATES[self.scenario],
                    "synthetic": True}
        return {"healthy": True, "restarts_rising": False,
                "error_rate": 0.001, "synthetic": True}

    def execute(self, action: RemediationAction) -> dict:
        """Apply remediation to the synthetic environment."""
        self.executed.append(action.kind)
        correct = ((self.scenario == "crashloop" and action.kind == "rollback_deployment")
                   or (self.scenario == "oom" and action.kind == "raise_memory_limit")
                   or (self.scenario == "dbpool"
                       and action.kind == "increase_db_connection_pool")
                   or (self.scenario == "certexpiry"
                       and action.kind == "renew_certificate")
                   or (self.scenario == "dependency"
                       and action.kind
                       == "enable_dependency_circuit_breaker")
                   or (self.scenario == "azdegraded"
                       and action.kind
                       == "shift_traffic_to_healthy_azs")
                   or (self.scenario == "cputhrottle"
                       and action.kind == "raise_cpu_limit")
                   or (self.scenario == "schemamigration"
                       and action.kind == "forward_fix_deployment")
                   or (self.scenario == "diskfull"
                       and action.kind
                       == "purge_rotated_logs_and_fix_retention"))
        # NOTE: expand_pvc deliberately does NOT clear the diskfull
        # fault on its own in this model: retention stays broken and
        # the volume refills; it is the safe headroom-buying fallback
        # when purging is blocked, not the root-cause fix.
        # NOTE: rollback_deployment deliberately does NOT clear the
        # schemamigration fault — v12 queries the dropped column.
        # The orchestrator guard should refuse it before it gets here.
        if correct:
            self.faulty = False
            if action.kind == "rollback_deployment":
                self.version = "v1"
            if action.kind == "forward_fix_deployment":
                self.version = "v13.1"
            return {"ok": True, "synthetic": True,
                    "detail": f"{action.kind} applied to {action.target}; fault cleared"}
        return {"ok": True, "synthetic": True,
                "detail": f"{action.kind} applied to {action.target}; fault persists"}

    def slo_window(self, service: str) -> dict:
        """Synthetic request counts for the SLO agent (labeled synthetic)."""
        total = 100_000
        rate = self._ERROR_RATES[self.scenario] if self.faulty else 0.001
        return {"good": total * (1 - rate), "total": total, "target": 0.999,
                "window": "1h", "synthetic": True}

    def traces(self, service: str) -> list[dict]:
        """Synthetic spans for the tracing agent (labeled synthetic)."""
        if not self.faulty:
            return [{"name": "GET /checkout", "service": service,
                     "duration_ms": 84, "error": False, "synthetic": True}]
        spans = {
            "crashloop": [
                {"name": "GET /checkout", "service": service,
                 "duration_ms": 12, "error": True, "synthetic": True}],
            "oom": [
                {"name": "GET /checkout", "service": service,
                 "duration_ms": 940, "error": True, "synthetic": True},
                {"name": "db.query orders", "service": service,
                 "duration_ms": 210, "error": False, "synthetic": True}],
            "certexpiry": [
                {"name": "tls handshake checkout-api", "service": service,
                 "duration_ms": 9, "error": True, "synthetic": True},
                {"name": "GET /checkout (internal, bypasses ingress)",
                 "service": service, "duration_ms": 71, "error": False,
                 "synthetic": True}],
            "dependency": [
                {"name": "GET /checkout", "service": service,
                 "duration_ms": 8400, "error": True, "synthetic": True},
                {"name": "payments-gateway authorize", "service": service,
                 "duration_ms": 8100, "error": True, "synthetic": True},
                {"name": "db.query orders", "service": service,
                 "duration_ms": 42, "error": False, "synthetic": True}],
            "azdegraded": [
                {"name": "GET /checkout", "service": service,
                 "duration_ms": 3900, "error": True, "synthetic": True},
                {"name": "upstream endpoint us-east-1a", "service": service,
                 "duration_ms": 3700, "error": True, "synthetic": True},
                {"name": "db.query orders", "service": service,
                 "duration_ms": 44, "error": False, "synthetic": True}],
            "cputhrottle": [
                {"name": "GET /checkout", "service": service,
                 "duration_ms": 4200, "error": True, "synthetic": True},
                {"name": "pricing calculation (cpu)", "service": service,
                 "duration_ms": 3980, "error": True, "synthetic": True},
                {"name": "db.query orders", "service": service,
                 "duration_ms": 38, "error": False, "synthetic": True}],
            "schemamigration": [
                {"name": "POST /checkout", "service": service,
                 "duration_ms": 310, "error": True, "synthetic": True},
                {"name": "payments authorize amount mismatch",
                 "service": service, "duration_ms": 180,
                 "error": True, "synthetic": True},
                {"name": "db.update orders total_minor",
                 "service": service, "duration_ms": 24,
                 "error": False, "synthetic": True}],
            "diskfull": [
                {"name": "POST /checkout", "service": service,
                 "duration_ms": 240, "error": True, "synthetic": True},
                {"name": "journal append (ENOSPC)", "service": service,
                 "duration_ms": 190, "error": True, "synthetic": True},
                {"name": "db.query orders", "service": service,
                 "duration_ms": 36, "error": False, "synthetic": True}],
            "dbpool": [
                {"name": "GET /checkout", "service": service,
                 "duration_ms": 5200, "error": True, "synthetic": True},
                {"name": "db connection pool wait", "service": service,
                 "duration_ms": 4800, "error": True, "synthetic": True},
                {"name": "db.query orders", "service": service,
                 "duration_ms": 38, "error": False, "synthetic": True}],
        }
        return spans[self.scenario]


    def security_findings(self, service: str) -> list[dict]:
        """Synthetic read-only security/config findings (labeled).

        Certificate posture is the M2 check: expiry + auto-renewal state.
        A healthy posture returns an explicit ok finding, which the
        security agent records as a check result, not as evidence of a
        problem. No secret values are ever included.
        """
        if self.scenario == "certexpiry" and self.faulty:
            return [
                {"check": "tls_certificate_expiry", "severity": "critical",
                 "summary": "TLS certificate has expired (notAfter 2h ago)",
                 "detail": "ingress serves an expired certificate; "
                           "clients fail x509 validation",
                 "synthetic": True},
                {"check": "tls_auto_renewal", "severity": "high",
                 "summary": "certificate auto-renewal is suspended",
                 "detail": "renewal CronJob suspend=true since ingress "
                           "migration 30d ago; expiry was preventable",
                 "synthetic": True},
            ]
        return [{"check": "tls_certificate_expiry", "severity": "ok",
                 "summary": "TLS certificate valid for 62 more days, "
                            "auto-renewal enabled",
                 "detail": "", "synthetic": True}]


    def cost_findings(self, service: str) -> list[dict]:
        """Synthetic read-only cost findings (labeled).

        Oversized requests / idle resources with estimated monthly
        savings. Findings only — the cost agent never terminates or
        resizes anything; a human decides. Estimates are synthetic.
        """
        if self.scenario == "cputhrottle" and self.faulty:
            # CPU is the bottleneck here; claiming an oversized cpu
            # request would contradict the throttling evidence.
            return [
                {"check": "oversized_memory_request",
                 "severity": "warning",
                 "summary": "memory request 2Gi vs p95 usage 700Mi "
                            "across 6 replicas",
                 "detail": "rightsizing memory request toward 1Gi "
                           "keeps 1.4x p95 buffer; cpu request/limit "
                           "must NOT be cut while throttling",
                 "monthly_savings_usd": 96, "synthetic": True},
                {"check": "idle_load_balancer", "severity": "warning",
                 "summary": "load balancer idle: 0 requests in 30d",
                 "detail": "no listener traffic since the ingress "
                           "migration; verify ownership before removal",
                 "monthly_savings_usd": 68, "synthetic": True},
            ]
        return [
            {"check": "oversized_cpu_request", "severity": "warning",
             "summary": "cpu request 2000m vs p95 usage 180m (9% "
                        "utilization) across 6 replicas",
             "detail": "rightsizing the request toward 500m keeps "
                       "2.7x p95 buffer",
             "monthly_savings_usd": 214, "synthetic": True},
            {"check": "idle_load_balancer", "severity": "warning",
             "summary": "load balancer idle: 0 requests in 30d",
             "detail": "no listener traffic since the ingress "
                       "migration; verify ownership before removal",
             "monthly_savings_usd": 68, "synthetic": True},
            {"check": "unattached_volume", "severity": "info",
             "summary": "unattached persistent volume 200Gi, last "
                        "attached 45d ago",
             "detail": "snapshot-then-delete candidate; retention "
                       "policy check required first",
             "monthly_savings_usd": 32, "synthetic": True},
        ]


    def cloud_findings(self, service: str) -> list[dict]:
        """Synthetic read-only cloud-infrastructure findings (labeled).

        AZ/node impairment + spare-capacity posture. Read-only: the
        cloud agent never terminates, cordons, or moves anything.
        """
        if self.scenario == "azdegraded" and self.faulty:
            return [
                {"check": "az_impairment", "severity": "critical",
                 "summary": "availability zone us-east-1a impaired: "
                            "provider-confirmed AZ impairment, 3 nodes "
                            "NotReady",
                 "detail": "impairment since 18m ago; other zones "
                           "normal per provider status",
                 "synthetic": True},
                {"check": "healthy_az_capacity", "severity": "info",
                 "summary": "healthy zones have spare capacity "
                            "(41% cpu headroom) to absorb replicas",
                 "detail": "capacity verified before any traffic "
                           "shift is recommended",
                 "synthetic": True},
            ]
        return [{"check": "az_health", "severity": "ok",
                 "summary": "all availability zones healthy, nodes Ready",
                 "detail": "", "synthetic": True}]
