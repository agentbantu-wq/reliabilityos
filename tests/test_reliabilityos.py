"""ReliabilityOS M1 tests. Run: python3 -m unittest discover -s tests -v"""
import json
import sys
import threading
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from reliabilityos import slo
from reliabilityos.adapters import (KubernetesClient, PrometheusClient,
                                    dedupe_alerts, parse_alertmanager,
                                    parse_otel_logs, parse_otel_traces)
from reliabilityos.agents import (AGENT_REGISTRY, AgentContext, Orchestrator,
                                  PolicyEngine)
from reliabilityos.models import (Evidence, ExecutionMode, Incident,
                                  IncidentState, InvalidTransition,
                                  RemediationAction)
from reliabilityos.providers import DemoProvider
from reliabilityos.redaction import redact
from reliabilityos.server import App, serve
from reliabilityos.store import Store


def run(scenario="crashloop", mode=ExecutionMode.RECOMMEND, approve=True):
    provider = DemoProvider(scenario)
    inc = Incident(title=f"KubePodCrashLooping: checkout-api",
                   service="checkout-api", synthetic=True, mode=mode)
    orch = Orchestrator()
    ctx = orch.investigate(inc, provider)
    orch.authorize_and_execute(ctx, approved=False)
    if approve and inc.state is IncidentState.AWAITING_APPROVAL:
        orch.authorize_and_execute(ctx, approved=True)
    return inc, provider, ctx


class TestStateMachine(unittest.TestCase):
    def test_valid_path(self):
        inc = Incident(title="t", service="s")
        for s in (IncidentState.INVESTIGATING, IncidentState.DIAGNOSED,
                  IncidentState.AWAITING_APPROVAL, IncidentState.REMEDIATING,
                  IncidentState.VERIFYING, IncidentState.RESOLVED):
            inc.transition(s)
        self.assertEqual(inc.state, IncidentState.RESOLVED)

    def test_invalid_transition_raises(self):
        inc = Incident(title="t", service="s")
        with self.assertRaises(InvalidTransition):
            inc.transition(IncidentState.RESOLVED)

    def test_terminal_states_locked(self):
        inc, _, _ = run()
        with self.assertRaises(InvalidTransition):
            inc.transition(IncidentState.INVESTIGATING)


class TestRedaction(unittest.TestCase):
    def test_key_value_secrets(self):
        out = redact("password=hunter2 token: abc123 api_key=xyz")
        self.assertNotIn("hunter2", out)
        self.assertNotIn("abc123", out)
        self.assertIn("[REDACTED]", out)

    def test_bearer_and_jwt_and_url_creds(self):
        self.assertNotIn("secret-token", redact("Authorization: Bearer secret-token"))
        self.assertIn("[REDACTED-JWT]", redact("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"))
        self.assertNotIn("p4ss", redact("postgres://user:p4ss@db:5432/app"))

    def test_demo_log_secret_redacted_in_evidence(self):
        inc, _, _ = run(approve=False)
        blob = json.dumps(inc.to_dict())
        self.assertNotIn("demo-secret-value", blob)


class TestAdapters(unittest.TestCase):
    def test_prometheus_instant_query_parsing(self):
        seen = {}

        def fake(method, url, headers=None, body=None):
            seen["url"] = url
            return {"status": "success", "data": {"resultType": "vector",
                    "result": [{"metric": {"pod": "a"}, "value": [1, "14"]}]}}

        out = PrometheusClient("http://prom:9090", transport=fake).query("up")
        self.assertEqual(out, [{"metric": {"pod": "a"}, "value": 14.0}])
        self.assertIn("/api/v1/query?query=up", seen["url"])

    def test_prometheus_range_and_error(self):
        def fake(method, url, headers=None, body=None):
            return {"status": "success", "data": {"resultType": "matrix",
                    "result": [{"metric": {}, "values": [[1, "2"], [2, "3"]]}]}}

        out = PrometheusClient(transport=fake).query_range("up", 0, 60)
        self.assertEqual(out[0]["values"], [(1.0, 2.0), (2.0, 3.0)])
        bad = PrometheusClient(transport=lambda *a, **k: {"status": "error"})
        with self.assertRaises(ValueError):
            bad.query("up")

    def test_k8s_request_construction_and_token_not_in_url(self):
        calls = []

        def fake(method, url, headers=None, body=None):
            calls.append((method, url, headers, body))
            return {"items": [{"metadata": {"name": "p1"}}]}

        k = KubernetesClient("https://k8s:6443", token="tok-123", transport=fake)
        self.assertEqual(k.list_pods("prod")[0]["metadata"]["name"], "p1")
        self.assertEqual(calls[-1][1], "https://k8s:6443/api/v1/namespaces/prod/pods")
        self.assertEqual(calls[-1][2]["Authorization"], "Bearer tok-123")
        k.rollout_restart("prod", "checkout-api", "2026-12-18T00:00:00Z")
        method, url, headers, body = calls[-1]
        self.assertEqual(method, "PATCH")
        self.assertIn("/deployments/checkout-api", url)
        self.assertIn(b"reliabilityos.io/restartedAt", body)
        k.scale("prod", "checkout-api", 5)
        self.assertIn(b'"replicas": 5', calls[-1][3])
        for _, url, _, _ in calls:
            self.assertNotIn("tok-123", url)

    def test_alertmanager_parse_and_dedupe(self):
        payload = {"alerts": [
            {"status": "firing", "labels": {"alertname": "KubePodCrashLooping",
             "service": "checkout-api", "severity": "critical"},
             "annotations": {"summary": "crashlooping"}, "fingerprint": "abc"},
            {"status": "firing", "labels": {"alertname": "KubePodCrashLooping",
             "service": "checkout-api", "severity": "critical"},
             "annotations": {}, "fingerprint": "abc"},
        ]}
        alerts = parse_alertmanager(payload)
        self.assertEqual(len(alerts), 2)
        fresh = dedupe_alerts(alerts, set())
        self.assertEqual(len(fresh), 1)
        self.assertEqual(fresh[0]["severity"], "critical")

    def test_otel_parsing(self):
        logs = parse_otel_logs({"resourceLogs": [{
            "resource": {"attributes": [{"key": "service.name",
                                          "value": {"stringValue": "api"}}]},
            "scopeLogs": [{"logRecords": [{
                "severityText": "ERROR",
                "body": {"stringValue": "boom token=leakme"}}]}]}]})
        self.assertEqual(logs[0]["service"], "api")
        self.assertNotIn("leakme", logs[0]["body"])
        spans = parse_otel_traces({"resourceSpans": [{
            "resource": {"attributes": []},
            "scopeSpans": [{"spans": [{"name": "GET /pay",
                                        "status": {"code": 2}}]}]}]})
        self.assertEqual(spans[0]["name"], "GET /pay")


class TestSLO(unittest.TestCase):
    def test_availability_and_budget(self):
        self.assertAlmostEqual(slo.availability(999, 1000), 0.999)
        self.assertAlmostEqual(slo.error_budget_remaining(1000, 1000, 0.999), 1.0)
        self.assertAlmostEqual(slo.error_budget_remaining(999, 1000, 0.999), 0.0)

    def test_burn_rate(self):
        # 1% errors against a 99.9% SLO = 10x burn.
        self.assertAlmostEqual(slo.burn_rate(990, 1000, 0.999), 10.0)
        self.assertEqual(slo.burn_alert_level(10.0), "fast")
        self.assertEqual(slo.burn_alert_level(20.0), "critical")
        self.assertEqual(slo.burn_alert_level(0.5), "none")
        self.assertEqual(slo.slo_summary(1000, 1000)["burn_rate"], 0.0)


class TestPolicy(unittest.TestCase):
    def setUp(self):
        self.policy = PolicyEngine()
        self.rollback = RemediationAction("rollback_deployment", "svc", "d",
                                          risk="medium")
        self.restart = RemediationAction("restart_pods", "svc", "d", risk="low")

    def test_observe_blocks_everything(self):
        ok, why = self.policy.authorize(self.restart, ExecutionMode.OBSERVE,
                                        approved=True)
        self.assertFalse(ok)
        self.assertIn("Observe", why)

    def test_recommend_needs_approval(self):
        self.assertFalse(self.policy.authorize(
            self.rollback, ExecutionMode.RECOMMEND)[0])
        self.assertTrue(self.policy.authorize(
            self.rollback, ExecutionMode.RECOMMEND, approved=True)[0])

    def test_autonomous_allowlist_only(self):
        self.assertTrue(self.policy.authorize(
            self.restart, ExecutionMode.AUTONOMOUS)[0])
        self.assertFalse(self.policy.authorize(
            self.rollback, ExecutionMode.AUTONOMOUS)[0])

    def test_forbidden_never_executes(self):
        bad = RemediationAction("delete_namespace", "svc", "d", risk="low")
        for mode in ExecutionMode:
            self.assertFalse(self.policy.authorize(bad, mode, approved=True)[0])


class TestLifecycle(unittest.TestCase):
    def test_crashloop_full_lifecycle(self):
        inc, provider, ctx = run()
        self.assertEqual(inc.state, IncidentState.RESOLVED)
        self.assertEqual(inc.top_hypothesis.remediation_kind, "rollback_deployment")
        self.assertGreaterEqual(inc.top_hypothesis.confidence, 0.9)
        self.assertTrue(inc.top_hypothesis.evidence_ids)
        self.assertEqual(inc.remediation.status, "verified")
        self.assertTrue(provider.health("checkout-api")["healthy"])
        self.assertIn("SYNTHETIC", inc.postmortem)
        self.assertGreater(len(ctx.audit), 8)

    def test_recommend_blocks_until_approval(self):
        inc, provider, _ = run(approve=False)
        self.assertEqual(inc.state, IncidentState.AWAITING_APPROVAL)
        self.assertEqual(provider.executed, [])

    def test_observe_refuses_execution(self):
        inc, provider, _ = run(mode=ExecutionMode.OBSERVE, approve=False)
        self.assertEqual(inc.state, IncidentState.OBSERVED)
        self.assertEqual(inc.remediation.status, "blocked")
        self.assertEqual(provider.executed, [])

    def test_oom_variant_generalizes(self):
        inc, _, _ = run(scenario="oom")
        self.assertEqual(inc.state, IncidentState.RESOLVED)
        self.assertIn("Memory exhaustion", inc.top_hypothesis.title)
        self.assertEqual(inc.top_hypothesis.remediation_kind, "raise_memory_limit")

    def test_no_evidence_no_hypothesis(self):
        inc = Incident(title="mystery", service="svc")
        ctx = AgentContext(incident=inc, provider=DemoProvider())
        hyps = AGENT_REGISTRY["root-cause-analysis"].run(ctx)
        self.assertEqual(hyps, [])

    def test_stub_agents_are_honest(self):
        # security-analysis real Dec 20, cost Dec 21, cloud Dec 22:
        # no stub agents remain in the registry.
        stubs = [n for n, a in AGENT_REGISTRY.items() if not a.implemented]
        self.assertEqual(stubs, [])

    def test_registry_covers_specialists(self):
        # 13 master-prompt specialists + verification; orchestrator coordinates.
        self.assertEqual(len(AGENT_REGISTRY), 14)


class TestStoreAndServer(unittest.TestCase):
    def test_store_roundtrip_and_audit(self):
        inc, _, ctx = run()
        store = Store()
        store.save_incident(inc)
        store.append_audit(ctx.audit)
        loaded = store.get_incident(inc.id)
        self.assertEqual(loaded.state, IncidentState.RESOLVED)
        self.assertEqual(loaded.top_hypothesis.title, inc.top_hypothesis.title)
        self.assertGreater(len(store.audit_for(inc.id)), 8)

    def test_http_api_end_to_end(self):
        app = App()
        server = serve("127.0.0.1", 0, app)
        port = server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            def call(method, path, body=None):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}{path}", method=method,
                    data=json.dumps(body).encode() if body is not None else None,
                    headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=5) as r:
                    return r.status, r.read().decode()

            self.assertEqual(json.loads(call("GET", "/health")[1])["status"], "ok")
            status, body = call("POST", "/api/demo/inject-crashloop",
                                {"mode": "recommend"})
            inc = json.loads(body)
            self.assertEqual(status, 201)
            self.assertEqual(inc["state"], "awaiting_approval")
            status, body = call("POST", f"/api/incidents/{inc['id']}/approve", {})
            self.assertEqual(json.loads(body)["state"], "resolved")
            status, body = call("GET", f"/api/incidents/{inc['id']}/postmortem")
            self.assertIn("Postmortem", body)
            # Alertmanager webhook + dedupe
            payload = {"alerts": [{"status": "firing",
                                   "labels": {"alertname": "HighErrorRate",
                                              "service": "api"},
                                   "annotations": {}, "fingerprint": "fp1"}]}
            first = json.loads(call("POST", "/api/webhooks/alertmanager", payload)[1])
            second = json.loads(call("POST", "/api/webhooks/alertmanager", payload)[1])
            self.assertEqual(len(first["created"]), 1)
            self.assertEqual(len(second["created"]), 0)
            self.assertIn("ReliabilityOS", call("GET", "/")[1])
        finally:
            server.shutdown()


if __name__ == "__main__":
    unittest.main()
