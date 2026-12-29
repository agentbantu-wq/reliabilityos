"""ReliabilityOS M2 continued (Dec 23): CPU-throttling latency/SLO-burn
scenario (7th), scenario-aware cost findings (no oversized-CPU claim
while throttling), SLO critical-burn evidence in the loop."""
import json
import sys
import threading
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from reliabilityos.agents import Orchestrator
from reliabilityos.models import (ExecutionMode, Incident, IncidentState,
                                  RemediationAction)
from reliabilityos.providers import DemoProvider
from reliabilityos.server import App, serve


def run(scenario, mode=ExecutionMode.RECOMMEND, approve=True,
        title="HighLatencySLOBurn: checkout-api"):
    provider = DemoProvider(scenario)
    inc = Incident(title=title, service="checkout-api",
                   synthetic=True, mode=mode)
    orch = Orchestrator()
    ctx = orch.investigate(inc, provider)
    orch.authorize_and_execute(ctx, approved=False)
    if approve and inc.state is IncidentState.AWAITING_APPROVAL:
        orch.authorize_and_execute(ctx, approved=True)
    return inc, provider, ctx


class TestCpuThrottleScenario(unittest.TestCase):
    def test_lifecycle_distinct_rca_and_slo_burn(self):
        inc, provider, _ = run("cputhrottle")
        self.assertEqual(inc.state, IncidentState.RESOLVED)
        self.assertEqual(inc.severity, "critical")
        self.assertIn("cpu throttling", inc.top_hypothesis.title.lower())
        self.assertEqual(inc.top_hypothesis.remediation_kind,
                         "raise_cpu_limit")
        self.assertGreaterEqual(inc.top_hypothesis.confidence, 0.9)
        self.assertEqual(provider.executed, ["raise_cpu_limit"])
        self.assertEqual(inc.remediation.risk, "medium")
        self.assertTrue(any("headroom" in p
                            for p in inc.remediation.preconditions))
        # SLO agent: 8% errors vs 99.9% target = 80x burn = critical.
        slo_ev = [e for e in inc.evidence if e.kind == "slo"]
        self.assertEqual(len(slo_ev), 1)
        self.assertIn("burn rate 80.0x (critical)", slo_ev[0].summary)
        # Trace evidence: cpu span dominates, db span fast.
        trace_ev = [e for e in inc.evidence if e.kind == "trace"]
        self.assertIn("pricing calculation (cpu) 3980ms ERROR",
                      trace_ev[0].detail)
        self.assertIn("db.query orders 38ms", trace_ev[0].detail)

    def test_cost_agent_does_not_contradict_throttling(self):
        inc, _, _ = run("cputhrottle")
        cost = [e for e in inc.evidence if e.kind == "cost"]
        self.assertTrue(cost)
        self.assertFalse(any("cpu request 2000m" in e.summary
                             for e in cost))
        self.assertTrue(any("memory request" in e.summary for e in cost))

    def test_observe_refuses_and_wrong_remediation_does_not_clear(self):
        inc, provider, _ = run("cputhrottle", ExecutionMode.OBSERVE,
                               approve=False)
        self.assertEqual(inc.state, IncidentState.OBSERVED)
        self.assertEqual(provider.executed, [])
        for kind in ("restart_pods", "scale_workload",
                     "raise_memory_limit"):
            provider.execute(RemediationAction(kind, "checkout-api",
                                               kind, risk="low"))
            self.assertTrue(provider.faulty, kind)

    def test_autonomous_does_not_auto_execute_medium_risk(self):
        inc, provider, _ = run("cputhrottle", ExecutionMode.AUTONOMOUS,
                               approve=False)
        self.assertEqual(inc.state, IncidentState.AWAITING_APPROVAL)
        self.assertEqual(provider.executed, [])

    def test_throttle_hypothesis_does_not_hijack_other_scenarios(self):
        # Latency appears in dbpool/az evidence too; their own RCA must
        # still win (signals are throttling-specific, not latency-only).
        for scenario, expected in (
                ("dbpool", "increase_db_connection_pool"),
                ("azdegraded", "shift_traffic_to_healthy_azs"),
                ("dependency", "enable_dependency_circuit_breaker")):
            inc, _, _ = run(scenario, title=f"demo {scenario}")
            self.assertEqual(inc.top_hypothesis.remediation_kind,
                             expected, scenario)
            self.assertEqual(inc.state, IncidentState.RESOLVED, scenario)

    def test_api_inject_cputhrottle(self):
        server = serve("127.0.0.1", 0, App())
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            port = server.server_address[1]
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/demo/inject-cputhrottle",
                method="POST", data=json.dumps(
                    {"mode": "recommend"}).encode(),
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=5) as r:
                self.assertEqual(r.status, 201)
                inc = json.loads(r.read().decode())
            self.assertEqual(inc["remediation"]["kind"], "raise_cpu_limit")
            self.assertEqual(inc["severity"], "critical")
        finally:
            server.shutdown()


if __name__ == "__main__":
    unittest.main()
