"""ReliabilityOS M2 continued (Dec 22): AZ-degradation scenario (6th),
real cloud agent (last stub retired), all-agents-implemented registry."""
import json
import sys
import threading
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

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


class TestAzDegradedScenario(unittest.TestCase):
    def test_lifecycle_distinct_rca(self):
        inc, provider, _ = run("azdegraded")
        self.assertEqual(inc.state, IncidentState.RESOLVED)
        self.assertIn("availability zone", inc.top_hypothesis.title.lower())
        self.assertEqual(inc.top_hypothesis.remediation_kind,
                         "shift_traffic_to_healthy_azs")
        self.assertGreaterEqual(inc.top_hypothesis.confidence, 0.9)
        self.assertEqual(provider.executed, ["shift_traffic_to_healthy_azs"])
        # Cloud evidence contributed; RCA must not blame a local deploy.
        self.assertTrue(any(e.kind == "cloud" for e in inc.evidence))
        self.assertNotIn("deployment", inc.top_hypothesis.title.lower())

    def test_observe_refuses_and_restart_does_not_clear(self):
        inc, provider, _ = run("azdegraded", ExecutionMode.OBSERVE,
                               approve=False)
        self.assertEqual(inc.state, IncidentState.OBSERVED)
        self.assertEqual(provider.executed, [])
        provider.execute(RemediationAction("restart_pods", "checkout-api",
                                           "restart", risk="low"))
        self.assertTrue(provider.faulty)

    def test_autonomous_does_not_auto_execute_medium_risk(self):
        inc, provider, _ = run("azdegraded", ExecutionMode.AUTONOMOUS,
                               approve=False)
        self.assertEqual(inc.state, IncidentState.AWAITING_APPROVAL)
        self.assertEqual(provider.executed, [])

    def test_api_inject_azdegraded(self):
        server = serve("127.0.0.1", 0, App())
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            port = server.server_address[1]
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/demo/inject-azdegraded",
                method="POST", data=json.dumps(
                    {"mode": "recommend"}).encode(),
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=5) as r:
                self.assertEqual(r.status, 201)
                inc = json.loads(r.read().decode())
            self.assertEqual(inc["remediation"]["kind"],
                             "shift_traffic_to_healthy_azs")
        finally:
            server.shutdown()


class TestCloudAgent(unittest.TestCase):
    def test_no_data_honest(self):
        inc = Incident(title="x", service="checkout-api")
        ctx = AgentContext(incident=inc, provider=BareProvider())
        out = AGENT_REGISTRY["cloud-infrastructure"].run(ctx)
        self.assertEqual(out["status"], "no_data")
        self.assertEqual(inc.evidence, [])

    def test_ok_posture_no_problem_evidence(self):
        inc = Incident(title="x", service="checkout-api", synthetic=True)
        ctx = AgentContext(incident=inc, provider=DemoProvider("crashloop"))
        out = AGENT_REGISTRY["cloud-infrastructure"].run(ctx)
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["findings"], 0)
        self.assertEqual([e for e in inc.evidence if e.kind == "cloud"], [])

    def test_all_registered_agents_implemented(self):
        # Cloud was the last stub; registry must now be fully real.
        stubs = [n for n, a in AGENT_REGISTRY.items() if not a.implemented]
        self.assertEqual(stubs, [])


if __name__ == "__main__":
    unittest.main()
