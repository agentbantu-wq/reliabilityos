"""ReliabilityOS M2 continued (Dec 24): bad-rollout + irreversible
schema-migration scenario (8th). Rollback is unsafe (old revision
queries the dropped column), so the correct remediation is a
high-risk forward fix, and an evidence-driven guard blocks rollback
at both proposal and execution time — approval cannot override it."""
import json
import sys
import threading
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from reliabilityos.agents import (AgentContext, Orchestrator,
                                  RemediationAgent,
                                  rollback_blocked_by_evidence)
from reliabilityos.models import (Evidence, ExecutionMode, Hypothesis,
                                  Incident, IncidentState,
                                  RemediationAction)
from reliabilityos.providers import DemoProvider
from reliabilityos.server import App, serve


def run(scenario, mode=ExecutionMode.RECOMMEND, approve=True,
        title="BadRolloutSchemaMigration: checkout-api"):
    provider = DemoProvider(scenario)
    inc = Incident(title=title, service="checkout-api",
                   synthetic=True, mode=mode)
    orch = Orchestrator()
    ctx = orch.investigate(inc, provider)
    orch.authorize_and_execute(ctx, approved=False)
    if approve and inc.state is IncidentState.AWAITING_APPROVAL:
        orch.authorize_and_execute(ctx, approved=True)
    return inc, provider, ctx


class TestSchemaMigrationScenario(unittest.TestCase):
    def test_lifecycle_forward_fix_high_risk(self):
        inc, provider, _ = run("schemamigration")
        self.assertEqual(inc.state, IncidentState.RESOLVED)
        self.assertEqual(inc.severity, "critical")
        self.assertIn("irreversible schema migration",
                      inc.top_hypothesis.title.lower())
        self.assertEqual(inc.top_hypothesis.remediation_kind,
                         "forward_fix_deployment")
        self.assertGreaterEqual(inc.top_hypothesis.confidence, 0.9)
        self.assertEqual(provider.executed, ["forward_fix_deployment"])
        self.assertEqual(provider.version, "v13.1")
        # First high-risk remediation in the corpus: approval was
        # required (run() approves only from awaiting_approval).
        self.assertEqual(inc.remediation.risk, "high")
        pre = " ".join(inc.remediation.preconditions)
        self.assertIn("rollback explicitly ruled out", pre)
        self.assertIn("backup", pre)
        self.assertIn("idempotent", pre)
        self.assertIn("never automated", inc.remediation.rollback_note)

    def test_observe_refuses_and_rollback_does_not_clear(self):
        inc, provider, _ = run("schemamigration", ExecutionMode.OBSERVE,
                               approve=False)
        self.assertEqual(inc.state, IncidentState.OBSERVED)
        self.assertEqual(provider.executed, [])
        # Even if something executed a rollback directly against the
        # environment, v12 queries the dropped column: fault persists.
        for kind in ("rollback_deployment", "restart_pods",
                     "scale_workload"):
            provider.execute(RemediationAction(kind, "checkout-api",
                                               kind, risk="low"))
            self.assertTrue(provider.faulty, kind)

    def test_autonomous_does_not_auto_execute_high_risk(self):
        inc, provider, _ = run("schemamigration",
                               ExecutionMode.AUTONOMOUS, approve=False)
        self.assertEqual(inc.state, IncidentState.AWAITING_APPROVAL)
        self.assertEqual(provider.executed, [])

    def test_guard_substitutes_forward_fix_for_rollback_proposal(self):
        # A winning rollback hypothesis + irreversible-migration
        # evidence must never produce a rollback proposal.
        provider = DemoProvider("schemamigration")
        inc = Incident(title="bad deploy", service="checkout-api",
                       synthetic=True, mode=ExecutionMode.RECOMMEND)
        inc.add_evidence(Evidence(
            kind="deployment", source="test",
            summary="irreversible schema migration 0042 dropped "
                    "orders.total_cents; rollback unsafe",
            synthetic=True))
        inc.hypotheses = [Hypothesis(
            title="Bad deployment", cause="bad revision",
            confidence=0.9, evidence_ids=[],
            remediation_kind="rollback_deployment")]
        ctx = AgentContext(incident=inc, provider=provider)
        action = RemediationAgent().propose(ctx)
        self.assertEqual(action.kind, "forward_fix_deployment")
        self.assertTrue(any("rollback proposal blocked" in t
                            for t in inc.timeline))

    def test_guard_refuses_approved_rollback_execution(self):
        # Defense in depth: manually-set rollback + explicit approval
        # still refused when evidence blocks it; nothing executes.
        provider = DemoProvider("schemamigration")
        inc = Incident(title="BadRolloutSchemaMigration: checkout-api",
                       service="checkout-api", synthetic=True,
                       mode=ExecutionMode.RECOMMEND)
        orch = Orchestrator()
        ctx = orch.investigate(inc, provider)
        inc.remediation = RemediationAction(
            "rollback_deployment", "checkout-api", "roll back to v12",
            risk="medium")
        resolved = orch.authorize_and_execute(ctx, approved=True)
        self.assertFalse(resolved)
        self.assertEqual(inc.remediation.status, "blocked")
        self.assertEqual(inc.state, IncidentState.OBSERVED)
        self.assertEqual(provider.executed, [])
        self.assertTrue(provider.faulty)

    def test_guard_does_not_block_plain_crashloop_rollback(self):
        # No migration evidence -> guard silent, crashloop still
        # diagnoses to rollback and resolves (no hijack/regression).
        inc, provider, _ = run("crashloop",
                               title="KubePodCrashLooping: checkout-api")
        self.assertIsNone(rollback_blocked_by_evidence(inc.evidence))
        self.assertEqual(inc.top_hypothesis.remediation_kind,
                         "rollback_deployment")
        self.assertEqual(inc.state, IncidentState.RESOLVED)
        self.assertEqual(provider.executed, ["rollback_deployment"])

    def test_api_inject_schemamigration(self):
        server = serve("127.0.0.1", 0, App())
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            port = server.server_address[1]
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/demo/inject-schemamigration",
                method="POST", data=json.dumps(
                    {"mode": "recommend"}).encode(),
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=5) as r:
                self.assertEqual(r.status, 201)
                inc = json.loads(r.read().decode())
            self.assertEqual(inc["remediation"]["kind"],
                             "forward_fix_deployment")
            self.assertEqual(inc["remediation"]["risk"], "high")
            self.assertEqual(inc["severity"], "critical")
            self.assertEqual(inc["state"], "awaiting_approval")
        finally:
            server.shutdown()


if __name__ == "__main__":
    unittest.main()
