"""ReliabilityOS M2 continued (Dec 25): disk-full / PVC saturation
scenario (9th). Rotated debug logs filled the volume after retention
was disabled; writes fail ENOSPC. Correct remediation is a high-risk
purge of past-retention rotated logs (central copies verified) plus
re-enabling retention — never PVC deletion, and expansion alone does
not fix unbounded growth. An evidence-driven guard blocks the purge
at proposal and execution time when evidence says the logs are the
sole copy / unshipped / under a preservation duty, substituting PVC
expansion; approval cannot override it."""
import json
import sys
import threading
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from reliabilityos.agents import (AgentContext, Orchestrator, PolicyEngine,
                                  RemediationAgent,
                                  log_purge_blocked_by_evidence)
from reliabilityos.models import (Evidence, ExecutionMode, Hypothesis,
                                  Incident, IncidentState,
                                  RemediationAction)
from reliabilityos.providers import DemoProvider
from reliabilityos.server import App, serve


def run(scenario, mode=ExecutionMode.RECOMMEND, approve=True,
        title="PersistentVolumeDiskFull: checkout-api"):
    provider = DemoProvider(scenario)
    inc = Incident(title=title, service="checkout-api",
                   synthetic=True, mode=mode)
    orch = Orchestrator()
    ctx = orch.investigate(inc, provider)
    orch.authorize_and_execute(ctx, approved=False)
    if approve and inc.state is IncidentState.AWAITING_APPROVAL:
        orch.authorize_and_execute(ctx, approved=True)
    return inc, provider, ctx


class TestDiskFullScenario(unittest.TestCase):
    def test_lifecycle_purge_and_fix_retention_high_risk(self):
        inc, provider, _ = run("diskfull")
        self.assertEqual(inc.state, IncidentState.RESOLVED)
        self.assertEqual(inc.severity, "critical")
        self.assertIn("disk saturation", inc.top_hypothesis.title.lower())
        self.assertEqual(inc.top_hypothesis.remediation_kind,
                         "purge_rotated_logs_and_fix_retention")
        self.assertGreaterEqual(inc.top_hypothesis.confidence, 0.9)
        self.assertEqual(provider.executed,
                         ["purge_rotated_logs_and_fix_retention"])
        # Deletion is destructive even when bounded: high risk,
        # approval required (run() approves only from
        # awaiting_approval).
        self.assertEqual(inc.remediation.risk, "high")
        pre = " ".join(inc.remediation.preconditions)
        self.assertIn("central log store copies", pre)
        self.assertIn("active log, audit log", pre)
        self.assertIn("retention job re-enabled", pre)
        self.assertIn("expand the PVC", inc.remediation.rollback_note)

    def test_observe_refuses_and_wrong_remediations_do_not_clear(self):
        inc, provider, _ = run("diskfull", ExecutionMode.OBSERVE,
                               approve=False)
        self.assertEqual(inc.state, IncidentState.OBSERVED)
        self.assertEqual(provider.executed, [])
        # Restart/scale/rollback do not free disk. Expansion alone
        # buys headroom but retention stays broken, so in this model
        # it is not the root-cause fix and does not clear the fault.
        for kind in ("restart_pods", "scale_workload",
                     "rollback_deployment", "expand_pvc"):
            provider.execute(RemediationAction(kind, "checkout-api",
                                               kind, risk="low"))
            self.assertTrue(provider.faulty, kind)

    def test_autonomous_does_not_auto_execute_high_risk(self):
        inc, provider, _ = run("diskfull", ExecutionMode.AUTONOMOUS,
                               approve=False)
        self.assertEqual(inc.state, IncidentState.AWAITING_APPROVAL)
        self.assertEqual(provider.executed, [])

    def test_delete_pvc_forbidden_in_all_modes(self):
        action = RemediationAction("delete_pvc", "checkout-api",
                                   "delete the volume", risk="low")
        for mode in ExecutionMode:
            allowed, reason = PolicyEngine().authorize(
                action, mode, approved=True)
            self.assertFalse(allowed, mode)
            self.assertIn("forbidden", reason)

    def _purge_incident_with_evidence(self, summary):
        provider = DemoProvider("diskfull")
        inc = Incident(title="disk full", service="checkout-api",
                       synthetic=True, mode=ExecutionMode.RECOMMEND)
        inc.add_evidence(Evidence(kind="log", source="test",
                                  summary=summary, synthetic=True))
        inc.hypotheses = [Hypothesis(
            title="Disk saturation", cause="rotated logs",
            confidence=0.9, evidence_ids=[],
            remediation_kind="purge_rotated_logs_and_fix_retention")]
        return inc, provider

    def test_guard_substitutes_expand_for_sole_copy_purge(self):
        inc, provider = self._purge_incident_with_evidence(
            "rotated logs are the sole copy; central shipping was "
            "never configured for this service")
        ctx = AgentContext(incident=inc, provider=provider)
        action = RemediationAgent().propose(ctx)
        self.assertEqual(action.kind, "expand_pvc")
        self.assertTrue(any("log purge proposal blocked" in t
                            for t in inc.timeline))

    def test_guard_triggers_on_preservation_evidence(self):
        for summary in (
                "logs not shipped to the central store yet",
                "legal hold in effect for checkout logs",
                "audit retention requires keeping these logs 7 years",
                "this volume holds the only copy of the order journal"):
            inc, _ = self._purge_incident_with_evidence(summary)
            self.assertIsNotNone(
                log_purge_blocked_by_evidence(inc.evidence), summary)

    def test_guard_refuses_approved_purge_execution(self):
        # Defense in depth: manually-set purge + explicit approval
        # still refused when evidence blocks it; nothing executes.
        inc, provider, ctx = run("diskfull", approve=False)
        inc.add_evidence(Evidence(
            kind="log", source="test",
            summary="correction: rotated logs are the sole copy, "
                    "central copies do not exist",
            synthetic=True))
        resolved = Orchestrator().authorize_and_execute(ctx,
                                                        approved=True)
        self.assertFalse(resolved)
        self.assertEqual(inc.remediation.status, "blocked")
        self.assertEqual(inc.state, IncidentState.OBSERVED)
        self.assertEqual(provider.executed, [])
        self.assertTrue(provider.faulty)

    def test_guard_does_not_block_verified_purge(self):
        # Positive evidence (central copies verified, retention
        # permits) must not trip the guard — no hijack/regression.
        inc, provider, _ = run("diskfull")
        self.assertIsNone(log_purge_blocked_by_evidence(inc.evidence))
        self.assertEqual(inc.state, IncidentState.RESOLVED)

    def test_api_inject_diskfull(self):
        server = serve("127.0.0.1", 0, App())
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            port = server.server_address[1]
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/demo/inject-diskfull",
                method="POST", data=json.dumps(
                    {"mode": "recommend"}).encode(),
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=5) as r:
                self.assertEqual(r.status, 201)
                inc = json.loads(r.read().decode())
            self.assertEqual(inc["remediation"]["kind"],
                             "purge_rotated_logs_and_fix_retention")
            self.assertEqual(inc["remediation"]["risk"], "high")
            self.assertEqual(inc["severity"], "critical")
            self.assertEqual(inc["state"], "awaiting_approval")
        finally:
            server.shutdown()


if __name__ == "__main__":
    unittest.main()
