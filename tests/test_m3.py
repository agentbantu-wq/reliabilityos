"""ReliabilityOS M2 continued (Dec 20): cert-expiry scenario, real
security agent, API hardening (bearer auth, signed webhooks, rate
limits, body cap, non-loopback guard)."""
import hashlib
import hmac
import json
import sys
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from reliabilityos.agents import AGENT_REGISTRY, AgentContext, Orchestrator
from reliabilityos.models import (ExecutionMode, Incident, IncidentState,
                                  RemediationAction)
from reliabilityos.providers import DemoProvider
from reliabilityos.server import App, RateLimiter, serve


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


class TestCertExpiryScenario(unittest.TestCase):
    def test_lifecycle_distinct_rca(self):
        inc, provider, _ = run("certexpiry")
        self.assertEqual(inc.state, IncidentState.RESOLVED)
        self.assertIn("certificate expired", inc.top_hypothesis.title.lower())
        self.assertEqual(inc.top_hypothesis.remediation_kind,
                         "renew_certificate")
        self.assertGreaterEqual(inc.top_hypothesis.confidence, 0.9)
        self.assertEqual(provider.executed, ["renew_certificate"])
        sec = [e for e in inc.evidence if e.kind == "security"]
        self.assertEqual(len(sec), 2)
        self.assertTrue(all(e.synthetic for e in sec))

    def test_observe_refuses_and_restart_does_not_clear(self):
        inc, provider, _ = run("certexpiry", ExecutionMode.OBSERVE,
                               approve=False)
        self.assertEqual(inc.state, IncidentState.OBSERVED)
        self.assertEqual(provider.executed, [])
        provider.execute(RemediationAction("restart_pods", "checkout-api",
                                           "restart", risk="low"))
        self.assertTrue(provider.faulty)


class TestSecurityAgent(unittest.TestCase):
    def test_implemented_ok_posture_no_problem_evidence(self):
        inc, _, _ = run("crashloop", approve=False)
        self.assertTrue(AGENT_REGISTRY["security-analysis"].implemented)
        self.assertEqual([e for e in inc.evidence if e.kind == "security"],
                         [])

    def test_no_data_is_honest(self):
        inc = Incident(title="t", service="s")
        ctx = AgentContext(incident=inc, provider=BareProvider())
        self.assertEqual(
            AGENT_REGISTRY["security-analysis"].run(ctx)["status"], "no_data")
        self.assertEqual(inc.evidence, [])


def start(app):
    server = serve("127.0.0.1", 0, app)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1]


def call(port, method, path, body=None, headers=None, raw=None):
    data = raw if raw is not None else (
        json.dumps(body).encode() if body is not None else None)
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}", method=method, data=data,
        headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode(), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), e.headers


class TestApiHardening(unittest.TestCase):
    def test_bearer_auth_required_when_token_set(self):
        server, port = start(App(api_token="test-token-123"))
        try:
            self.assertEqual(call(port, "GET", "/health")[0], 200)
            self.assertEqual(call(port, "GET", "/api/incidents")[0], 401)
            self.assertEqual(call(port, "GET", "/api/incidents", headers={
                "Authorization": "Bearer wrong"})[0], 401)
            status, _, headers = call(port, "GET", "/api/incidents", headers={
                "Authorization": "Bearer test-token-123"})
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(call(port, "POST", "/api/demo/inject-certexpiry",
                                  {"mode": "recommend"})[0], 401)
            status, body, _ = call(
                port, "POST", "/api/demo/inject-certexpiry",
                {"mode": "recommend"},
                headers={"Authorization": "Bearer test-token-123"})
            self.assertEqual(status, 201)
            inc = json.loads(body)
            self.assertEqual(inc["remediation"]["kind"], "renew_certificate")
            self.assertEqual(inc["state"], "awaiting_approval")
        finally:
            server.shutdown()

    def test_signed_webhooks(self):
        server, port = start(App(webhook_secret="whsec-test"))
        try:
            payload = {"alerts": [{"status": "firing",
                                   "labels": {"alertname": "HighErrorRate",
                                              "service": "api"},
                                   "annotations": {}, "fingerprint": "fp9"}]}
            raw = json.dumps(payload).encode()
            self.assertEqual(call(port, "POST", "/api/webhooks/alertmanager",
                                  raw=raw)[0], 401)
            sig = "sha256=" + hmac.new(b"whsec-test", raw,
                                       hashlib.sha256).hexdigest()
            status, body, _ = call(
                port, "POST", "/api/webhooks/alertmanager", raw=raw,
                headers={"X-ReliabilityOS-Signature": sig})
            self.assertEqual(status, 200)
            self.assertEqual(len(json.loads(body)["created"]), 1)
            bad = "sha256=" + "0" * 64
            self.assertEqual(call(
                port, "POST", "/api/webhooks/alertmanager", raw=raw,
                headers={"X-ReliabilityOS-Signature": bad})[0], 401)
        finally:
            server.shutdown()

    def test_rate_limit_and_body_guards(self):
        server, port = start(App(rate_limit_per_minute=3,
                                 max_body_bytes=64))
        try:
            codes = [call(port, "GET", "/api/incidents")[0] for _ in range(5)]
            self.assertEqual(codes[:3], [200, 200, 200])
            self.assertIn(429, codes[3:])
        finally:
            server.shutdown()
        server, port = start(App(max_body_bytes=64))
        try:
            self.assertEqual(call(port, "POST", "/api/demo/inject-oom",
                                  raw=b"x" * 100)[0], 413)
            self.assertEqual(call(port, "POST", "/api/demo/inject-oom",
                                  raw=b"not json")[0], 400)
            self.assertEqual(call(port, "POST", "/api/demo/inject-oom",
                                  {"mode": "yolo"})[0], 400)
        finally:
            server.shutdown()

    def test_rate_limiter_unit_and_nonloopback_guard(self):
        rl = RateLimiter(2)
        self.assertTrue(rl.allow("1.2.3.4", now=600.0))
        self.assertTrue(rl.allow("1.2.3.4", now=610.0))
        self.assertFalse(rl.allow("1.2.3.4", now=620.0))
        self.assertTrue(rl.allow("1.2.3.4", now=660.0))  # next window
        with self.assertRaises(ValueError):
            serve("0.0.0.0", 0, App(api_token=""))
        server, _ = start(App(api_token="tok"))  # loopback + token fine
        server.shutdown()


if __name__ == "__main__":
    unittest.main()
