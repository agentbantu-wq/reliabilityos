"""ReliabilityOS M2 continued (Dec 21): dependency-failure scenario,
real cost agent (read-only), SLO burn-threshold regression corpus."""
import json
import sys
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from reliabilityos import slo as slo_math
from reliabilityos.agents import AGENT_REGISTRY, AgentContext, Orchestrator
from reliabilityos.models import (ExecutionMode, Incident, IncidentState,
                                  RemediationAction)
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
    synthetic = False


class TestDependencyScenario(unittest.TestCase):
    def test_lifecycle_distinct_rca(self):
        inc, provider, _ = run("dependency")
        self.assertEqual(inc.state, IncidentState.RESOLVED)
        self.assertIn("circuit breaker", inc.top_hypothesis.title.lower())
        self.assertEqual(inc.top_hypothesis.remediation_kind,
                         "enable_dependency_circuit_breaker")
        self.assertGreaterEqual(inc.top_hypothesis.confidence, 0.9)
        self.assertEqual(provider.executed,
                         ["enable_dependency_circuit_breaker"])
        # Local pods healthy: RCA must not blame a local fault.
        self.assertNotIn("crashloop", inc.top_hypothesis.title.lower())
        self.assertNotIn("memory", inc.top_hypothesis.title.lower())

    def test_observe_refuses_and_restart_does_not_clear(self):
        inc, provider, _ = run("dependency", ExecutionMode.OBSERVE,
                               approve=False)
        self.assertEqual(inc.state, IncidentState.OBSERVED)
        self.assertEqual(provider.executed, [])
        provider.execute(RemediationAction("restart_pods", "checkout-api",
                                           "restart", risk="low"))
        self.assertTrue(provider.faulty)

    def test_autonomous_does_not_auto_execute_medium_risk(self):
        inc, provider, _ = run("dependency", ExecutionMode.AUTONOMOUS,
                               approve=False)
        self.assertEqual(inc.state, IncidentState.AWAITING_APPROVAL)
        self.assertEqual(provider.executed, [])

    def test_api_inject_dependency(self):
        server = serve("127.0.0.1", 0, App())
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            port = server.server_address[1]
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/demo/inject-dependency",
                method="POST", data=json.dumps(
                    {"mode": "recommend"}).encode(),
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=5) as r:
                self.assertEqual(r.status, 201)
                inc = json.loads(r.read().decode())
            self.assertEqual(inc["remediation"]["kind"],
                             "enable_dependency_circuit_breaker")
            self.assertEqual(inc["state"], "awaiting_approval")
        finally:
            server.shutdown()


class TestCostAgent(unittest.TestCase):
    def test_findings_evidence_and_savings(self):
        inc, _, _ = run("crashloop", approve=False)
        self.assertTrue(AGENT_REGISTRY["cost-optimization"].implemented)
        cost = [e for e in inc.evidence if e.kind == "cost"]
        self.assertEqual(len(cost), 3)
        self.assertTrue(all(e.synthetic for e in cost))
        # Cost evidence must not hijack the RCA.
        self.assertEqual(inc.top_hypothesis.remediation_kind,
                         "rollback_deployment")

    def test_savings_sum_and_read_only(self):
        inc = Incident(title="t", service="checkout-api", synthetic=True)
        provider = DemoProvider("dependency")
        ctx = AgentContext(incident=inc, provider=provider)
        result = AGENT_REGISTRY["cost-optimization"].run(ctx)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["findings"], 3)
        self.assertEqual(result["estimated_monthly_savings_usd"], 314.0)
        self.assertEqual(provider.executed, [])  # never changes anything

    def test_no_data_is_honest(self):
        inc = Incident(title="t", service="s")
        ctx = AgentContext(incident=inc, provider=BareProvider())
        self.assertEqual(
            AGENT_REGISTRY["cost-optimization"].run(ctx)["status"],
            "no_data")
        self.assertEqual(inc.evidence, [])

    def test_malformed_savings_not_counted(self):
        class WeirdProvider:
            synthetic = False

            def cost_findings(self, service):
                return [
                    {"check": "a", "summary": "finding a",
                     "monthly_savings_usd": "lots"},
                    {"check": "b", "summary": "finding b",
                     "monthly_savings_usd": -50},
                    {"check": "c", "summary": "finding c",
                     "monthly_savings_usd": True},
                    {"check": "d", "summary": "finding d",
                     "monthly_savings_usd": 25},
                ]

        inc = Incident(title="t", service="s")
        ctx = AgentContext(incident=inc, provider=WeirdProvider())
        result = AGENT_REGISTRY["cost-optimization"].run(ctx)
        self.assertEqual(result["estimated_monthly_savings_usd"], 25.0)
        self.assertEqual(len([e for e in inc.evidence
                              if e.kind == "cost"]), 4)


class TestSloBurnThresholds(unittest.TestCase):
    """Multi-window burn alert boundaries (regression corpus)."""

    def test_threshold_boundaries(self):
        self.assertEqual(slo_math.burn_alert_level(0.0), "none")
        self.assertEqual(slo_math.burn_alert_level(1.0), "none")
        self.assertEqual(slo_math.burn_alert_level(1.01), "slow")
        self.assertEqual(slo_math.burn_alert_level(5.99), "slow")
        self.assertEqual(slo_math.burn_alert_level(6.0), "fast")
        self.assertEqual(slo_math.burn_alert_level(14.39), "fast")
        self.assertEqual(slo_math.burn_alert_level(14.4), "critical")
        self.assertEqual(slo_math.burn_alert_level(380.0), "critical")

    def test_dependency_burn_is_critical(self):
        provider = DemoProvider("dependency")
        w = provider.slo_window("checkout-api")
        summary = slo_math.slo_summary(w["good"], w["total"], w["target"])
        self.assertEqual(summary["burn_alert"], "critical")
        self.assertLess(summary["error_budget_remaining"], 0)


if __name__ == "__main__":
    unittest.main()
