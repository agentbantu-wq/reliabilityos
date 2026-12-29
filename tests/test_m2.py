"""ReliabilityOS M2 tests (Dec 19): dbpool scenario, SLO/tracing agents,
PagerDuty/Opsgenie/Sentry alert sources, Slack notification payload."""
import json
import sys
import threading
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from reliabilityos.adapters import (build_slack_payload, parse_opsgenie,
                                    parse_pagerduty, parse_sentry,
                                    send_slack_notification)
from reliabilityos.agents import AGENT_REGISTRY, AgentContext, Orchestrator
from reliabilityos.models import ExecutionMode, Incident, IncidentState
from reliabilityos.providers import DemoProvider
from reliabilityos.server import App, serve


def run(scenario, mode=ExecutionMode.RECOMMEND, approve=True):
    provider = DemoProvider(scenario)
    inc = Incident(title=f"demo {scenario}", service="checkout-api",
                   synthetic=True, mode=mode)
    orch = Orchestrator()
    ctx = orch.investigate(inc, provider)
    orch.authorize_and_execute(ctx, approved=False)
    if approve and inc.state is IncidentState.AWAITING_APPROVAL:
        orch.authorize_and_execute(ctx, approved=True)
    return inc, provider, ctx


class BareProvider:
    """Provider with no traces/slo_window — agents must say no_data."""
    synthetic = False


class TestDbPoolScenario(unittest.TestCase):
    def test_dbpool_lifecycle_distinct_rca(self):
        inc, provider, _ = run("dbpool")
        self.assertEqual(inc.state, IncidentState.RESOLVED)
        self.assertIn("connection pool", inc.top_hypothesis.title.lower())
        self.assertEqual(inc.top_hypothesis.remediation_kind,
                         "increase_db_connection_pool")
        self.assertGreaterEqual(inc.top_hypothesis.confidence, 0.9)
        self.assertEqual(provider.executed, ["increase_db_connection_pool"])
        kinds = {e.kind for e in inc.evidence}
        self.assertIn("trace", kinds)
        self.assertIn("slo", kinds)

    def test_dbpool_observe_refuses(self):
        inc, provider, _ = run("dbpool", ExecutionMode.OBSERVE, approve=False)
        self.assertEqual(inc.state, IncidentState.OBSERVED)
        self.assertEqual(provider.executed, [])

    def test_wrong_remediation_does_not_clear_fault(self):
        provider = DemoProvider("dbpool")
        from reliabilityos.models import RemediationAction
        provider.execute(RemediationAction("restart_pods", "checkout-api",
                                           "restart", risk="low"))
        self.assertTrue(provider.faulty)


class TestSloAndTracingAgents(unittest.TestCase):
    def test_agents_implemented_and_evidence_backed(self):
        inc, _, _ = run("crashloop", approve=False)
        self.assertTrue(AGENT_REGISTRY["slo-intelligence"].implemented)
        self.assertTrue(AGENT_REGISTRY["distributed-tracing"].implemented)
        slo_ev = [e for e in inc.evidence if e.kind == "slo"]
        self.assertEqual(len(slo_ev), 1)
        self.assertIn("burn rate 380.0x", slo_ev[0].summary)
        self.assertIn("critical", slo_ev[0].summary)
        trace_ev = [e for e in inc.evidence if e.kind == "trace"]
        self.assertEqual(len(trace_ev), 1)
        self.assertTrue(trace_ev[0].synthetic)

    def test_no_data_is_honest(self):
        inc = Incident(title="t", service="s")
        ctx = AgentContext(incident=inc, provider=BareProvider())
        self.assertEqual(AGENT_REGISTRY["slo-intelligence"].run(ctx)["status"],
                         "no_data")
        self.assertEqual(
            AGENT_REGISTRY["distributed-tracing"].run(ctx)["status"], "no_data")
        self.assertEqual(inc.evidence, [])


class TestAlertSourceParsers(unittest.TestCase):
    def test_pagerduty_v3_triggered_and_resolved(self):
        base = {"event": {"event_type": "incident.triggered", "data": {
            "id": "P123", "title": "High error rate", "urgency": "high",
            "service": {"summary": "checkout-api"},
            "created_at": "2026-12-19T10:00:00Z"}}}
        a = parse_pagerduty(base)[0]
        self.assertEqual((a["status"], a["severity"], a["service"]),
                         ("firing", "critical", "checkout-api"))
        base["event"]["event_type"] = "incident.resolved"
        self.assertEqual(parse_pagerduty(base)[0]["status"], "resolved")
        self.assertEqual(a["fingerprint"],
                         parse_pagerduty(base)[0]["fingerprint"])

    def test_opsgenie_webhook_and_api(self):
        a = parse_opsgenie({"action": "Create", "alert": {
            "message": "Pool saturation", "priority": "P1",
            "source": "checkout-api", "alertId": "og-1"}})[0]
        self.assertEqual((a["status"], a["severity"]), ("firing", "critical"))
        b = parse_opsgenie({"message": "Disk full", "priority": "P4",
                            "status": "closed", "tinyId": "42"})[0]
        self.assertEqual((b["status"], b["severity"]), ("resolved", "warning"))
        self.assertEqual(parse_opsgenie({"action": "Create", "alert": {}}), [])

    def test_sentry_unresolved_is_firing_not_resolved(self):
        payload = {"data": {"issue": {
            "id": "99", "title": "Timeout acquiring connection",
            "culprit": "checkout.views", "level": "error",
            "status": "unresolved", "project": {"slug": "checkout-api"}}}}
        a = parse_sentry(payload)[0]
        self.assertEqual(a["status"], "firing")
        payload["data"]["issue"]["status"] = "resolved"
        self.assertEqual(parse_sentry(payload)[0]["status"], "resolved")
        self.assertEqual(parse_sentry({"data": {}}), [])


class TestSlackNotification(unittest.TestCase):
    def test_payload_redacts_and_send_uses_transport(self):
        payload = build_slack_payload(
            "DB pool saturation token=leakme", "checkout-api", "critical",
            "awaiting_approval", remediation="increase_db_connection_pool")
        self.assertNotIn("leakme", json.dumps(payload))
        calls = []
        send_slack_notification(
            "https://hooks.slack.com/services/T/B/secret", payload,
            transport=lambda m, u, h, b: calls.append((m, u, b)) or {"ok": True})
        self.assertEqual(calls[0][0], "POST")
        self.assertIn(b"increase_db_connection_pool", calls[0][2])

    def test_http_webhook_rejected(self):
        with self.assertRaises(ValueError):
            send_slack_notification("http://hooks.slack.com/x", {},
                                    transport=lambda *a: None)


class TestServerM2(unittest.TestCase):
    def test_webhooks_and_dbpool_inject(self):
        app = App()
        server = serve("127.0.0.1", 0, app)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            def call(path, body):
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}{path}", method="POST",
                    data=json.dumps(body).encode(),
                    headers={"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=5) as r:
                    return r.status, json.loads(r.read())

            pd = {"event": {"event_type": "incident.triggered", "data": {
                "id": "P1", "title": "Pool saturation", "urgency": "high",
                "service": {"summary": "checkout-api"}}}}
            self.assertEqual(len(call("/api/webhooks/pagerduty", pd)[1]["created"]), 1)
            self.assertEqual(len(call("/api/webhooks/pagerduty", pd)[1]["created"]), 0)
            resolved = {"data": {"issue": {"id": "7", "title": "x",
                        "status": "resolved", "level": "error",
                        "project": {"slug": "api"}}}}
            self.assertEqual(
                len(call("/api/webhooks/sentry", resolved)[1]["created"]), 0)
            status, inc = call("/api/demo/inject-dbpool", {"mode": "recommend"})
            self.assertEqual(status, 201)
            self.assertEqual(inc["state"], "awaiting_approval")
            self.assertEqual(inc["remediation"]["kind"],
                             "increase_db_connection_pool")
        finally:
            server.shutdown()


if __name__ == "__main__":
    unittest.main()
