"""HTTP API + minimal incident command page (stdlib http.server)."""
from __future__ import annotations

import hashlib
import hmac
import html
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from .adapters import (dedupe_alerts, parse_alertmanager, parse_opsgenie,
                       parse_pagerduty, parse_sentry)
from .agents import Orchestrator
from .models import ExecutionMode, Incident
from .providers import DemoProvider
from .store import Store


class RateLimiter:
    """Per-client fixed-window limiter (stdlib, thread-safe)."""

    def __init__(self, limit_per_minute: int = 300):
        self.limit = limit_per_minute
        self._window: dict[str, tuple[int, int]] = {}
        self._lock = threading.Lock()

    def allow(self, client: str, now: float | None = None) -> bool:
        if self.limit <= 0:
            return True
        minute = int((now if now is not None else time.time()) // 60)
        with self._lock:
            start, count = self._window.get(client, (minute, 0))
            if start != minute:
                start, count = minute, 0
            count += 1
            self._window[client] = (start, count)
            return count <= self.limit


class App:
    """Wires store + orchestrator + demo providers; transport-agnostic.

    Hardening (Dec 20): optional bearer-token auth for the API/command
    page (env RELIABILITYOS_API_TOKEN), optional HMAC-SHA256 signed
    webhooks (env RELIABILITYOS_WEBHOOK_SECRET, header
    X-ReliabilityOS-Signature: sha256=<hex of raw body>), per-client
    rate limiting, and a request-body size cap. With no token set the
    API is local-dev only — serve() refuses non-loopback binds then.
    Tokens/secrets are never logged or returned.
    """

    def __init__(self, store: Store | None = None,
                 api_token: str | None = None,
                 webhook_secret: str | None = None,
                 rate_limit_per_minute: int = 300,
                 max_body_bytes: int = 1_000_000):
        self.store = store or Store()
        self.orchestrator = Orchestrator()
        self.providers: dict[str, DemoProvider] = {}
        self.api_token = (api_token if api_token is not None
                          else os.environ.get("RELIABILITYOS_API_TOKEN")
                          or None)
        self.webhook_secret = (
            webhook_secret if webhook_secret is not None
            else os.environ.get("RELIABILITYOS_WEBHOOK_SECRET") or None)
        self.rate_limiter = RateLimiter(rate_limit_per_minute)
        self.max_body_bytes = max_body_bytes

    def inject_demo(self, scenario: str = "crashloop",
                    mode: str = "recommend") -> Incident:
        provider = DemoProvider(scenario)
        title = {"crashloop": "KubePodCrashLooping: checkout-api",
                 "oom": "KubePodOOMKilled: checkout-api",
                 "dbpool": "DBConnectionPoolSaturation: checkout-api",
                 "certexpiry": "TLSCertificateExpired: checkout-api",
                 "dependency": "DownstreamDependencyFailure: checkout-api",
                 "azdegraded": "AvailabilityZoneDegraded: checkout-api",
                 "cputhrottle": "HighLatencySLOBurn: checkout-api",
                 "schemamigration": "BadRolloutSchemaMigration: checkout-api",
                 "diskfull": "PersistentVolumeDiskFull: checkout-api"
                 }[scenario]
        inc = Incident(title=title, service=provider.service, synthetic=True,
                       mode=ExecutionMode(mode),
                       fingerprint=f"demo-{scenario}-{id(provider)}")
        self.providers[inc.id] = provider
        ctx = self.orchestrator.investigate(inc, provider)
        self.orchestrator.authorize_and_execute(ctx, approved=False)
        if not inc.postmortem:
            from .agents import AGENT_REGISTRY
            AGENT_REGISTRY["postmortem-generation"].run(ctx)
        self.store.save_incident(inc)
        self.store.append_audit(ctx.audit)
        return inc

    def approve(self, incident_id: str) -> Incident | None:
        inc = self.store.get_incident(incident_id)
        provider = self.providers.get(incident_id)
        if inc is None or provider is None:
            return inc
        from .agents import AgentContext
        ctx = AgentContext(incident=inc, provider=provider)
        ctx.log("user", "approval granted")
        self.orchestrator.authorize_and_execute(ctx, approved=True)
        self.store.save_incident(inc)
        self.store.append_audit(ctx.audit)
        return inc

    def ingest_alertmanager(self, payload: dict) -> list[Incident]:
        return self.ingest_alerts(parse_alertmanager(payload))

    def ingest_alerts(self, parsed: list[dict]) -> list[Incident]:
        """Any normalized alert source -> Observe-mode incidents, deduped.
        Only firing alerts create incidents; acknowledged/resolved don't."""
        alerts = dedupe_alerts(parsed, self.store.seen_fingerprints())
        created = []
        for a in alerts:
            if a["status"] != "firing":
                continue
            inc = Incident(title=f"{a['alertname']}: {a['service']}",
                           service=a["service"], severity=a["severity"],
                           fingerprint=a["fingerprint"],
                           mode=ExecutionMode.OBSERVE)  # safe default
            self.store.save_incident(inc)
            created.append(inc)
        return created


def _page(app: App) -> str:
    rows = []
    for inc in app.store.list_incidents():
        top = inc.top_hypothesis
        rows.append(
            "<section class=card>"
            f"<h2>{html.escape(inc.title)} "
            f"<span class=badge>{inc.state.value}</span> "
            f"<span class=badge>{inc.severity}</span>"
            + (" <span class=badge>synthetic</span>" if inc.synthetic else "")
            + "</h2>"
            + (f"<p><b>Probable cause:</b> {html.escape(top.title)} "
               f"({top.confidence:.0%} confidence, "
               f"{len(top.evidence_ids)} evidence items)</p>" if top else "")
            + (f"<p><b>Remediation:</b> {html.escape(inc.remediation.kind)} — "
               f"{html.escape(inc.remediation.status)} "
               f"(risk {inc.remediation.risk})</p>" if inc.remediation else "")
            + "<h3>Evidence</h3><ul>"
            + "".join(f"<li>[{e.kind}] {html.escape(e.summary)}</li>"
                      for e in inc.evidence)
            + "</ul><h3>Timeline</h3><ol>"
            + "".join(f"<li>{html.escape(t)}</li>" for t in inc.timeline)
            + "</ol></section>")
    body = "".join(rows) or "<p>No incidents yet. POST /api/demo/inject-crashloop</p>"
    return ("<!doctype html><html><head><meta charset=utf-8>"
            "<title>ReliabilityOS — Incident Command</title><style>"
            "body{font-family:system-ui,sans-serif;margin:2rem;background:#0f172a;color:#e2e8f0}"
            ".card{background:#1e293b;border:1px solid #334155;border-radius:12px;"
            "padding:1rem 1.25rem;margin:1rem 0}h1{font-size:1.4rem}"
            ".badge{background:#334155;border-radius:999px;padding:.1rem .6rem;"
            "font-size:.75rem}li{margin:.2rem 0}</style></head><body>"
            "<h1>ReliabilityOS — Incident Command</h1>"
            "<p>AI Reliability Control Plane · Observe is the default mode · "
            "evidence before conclusions</p>" + body + "</body></html>")


def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # keep stdout clean
            pass

        def _send(self, code: int, body: bytes, ctype: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code: int, obj) -> None:
            self._send(code, json.dumps(obj).encode(), "application/json")

        def _read_body(self) -> tuple[bytes, dict | None, int]:
            """(raw, parsed-or-None, error-status-0-if-ok)."""
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return b"", None, 400
            if n > app.max_body_bytes:
                return b"", None, 413
            raw = self.rfile.read(n) if n else b""
            if not raw:
                return raw, {}, 0
            try:
                parsed = json.loads(raw)
            except ValueError:
                return raw, None, 400
            if not isinstance(parsed, dict):
                return raw, None, 400
            return raw, parsed, 0

        def _rate_ok(self) -> bool:
            if app.rate_limiter.allow(self.client_address[0]):
                return True
            self._json(429, {"error": "rate limit exceeded"})
            return False

        def _api_authorized(self) -> bool:
            if not app.api_token:
                return True
            header = self.headers.get("Authorization") or ""
            token = header[7:] if header.startswith("Bearer ") else ""
            if token and hmac.compare_digest(token, app.api_token):
                return True
            self._json(401, {"error": "unauthorized"})
            return False

        def _webhook_authorized(self, raw: bytes) -> bool:
            if not app.webhook_secret:
                return True
            header = self.headers.get("X-ReliabilityOS-Signature") or ""
            expected = "sha256=" + hmac.new(
                app.webhook_secret.encode(), raw, hashlib.sha256).hexdigest()
            if hmac.compare_digest(header, expected):
                return True
            self._json(401, {"error": "invalid webhook signature"})
            return False

        def do_GET(self):
            path = urlparse(self.path).path
            if path == "/health":
                return self._json(200, {"status": "ok", "service": "reliabilityos"})
            if not self._rate_ok() or not self._api_authorized():
                return
            if path == "/":
                return self._send(200, _page(app).encode(), "text/html; charset=utf-8")
            if path == "/api/incidents":
                return self._json(200, [i.to_dict() for i in app.store.list_incidents()])
            parts = path.strip("/").split("/")
            if len(parts) == 3 and parts[:2] == ["api", "incidents"]:
                inc = app.store.get_incident(parts[2])
                return self._json(200 if inc else 404,
                                  inc.to_dict() if inc else {"error": "not found"})
            if len(parts) == 4 and parts[:2] == ["api", "incidents"] \
                    and parts[3] == "postmortem":
                inc = app.store.get_incident(parts[2])
                if not inc:
                    return self._json(404, {"error": "not found"})
                return self._send(200, inc.postmortem.encode(),
                                  "text/markdown; charset=utf-8")
            if len(parts) == 4 and parts[:2] == ["api", "incidents"] \
                    and parts[3] == "audit":
                return self._json(200, app.store.audit_for(parts[2]))
            return self._json(404, {"error": "not found"})

        def do_POST(self):
            path = urlparse(self.path).path
            if not self._rate_ok():
                return
            raw, body, err = self._read_body()
            if err:
                return self._json(err, {"error": "invalid or oversized body"})
            parsers = {"/api/webhooks/alertmanager": parse_alertmanager,
                       "/api/webhooks/pagerduty": parse_pagerduty,
                       "/api/webhooks/opsgenie": parse_opsgenie,
                       "/api/webhooks/sentry": parse_sentry}
            if path in parsers:
                if not self._webhook_authorized(raw):
                    return
                parsed = parsers[path](body)
                created = app.ingest_alerts(parsed)
                return self._json(200, {"created": [i.id for i in created],
                                        "deduped_or_resolved":
                                        len(parsed) - len(created)})
            if not self._api_authorized():
                return
            if path in ("/api/demo/inject-crashloop", "/api/demo/inject-oom",
                        "/api/demo/inject-dbpool",
                        "/api/demo/inject-certexpiry",
                        "/api/demo/inject-dependency",
                        "/api/demo/inject-azdegraded",
                        "/api/demo/inject-cputhrottle",
                        "/api/demo/inject-schemamigration",
                        "/api/demo/inject-diskfull"):
                scenario = path.rsplit("-", 1)[1]
                mode = body.get("mode", "recommend")
                if mode not in ("observe", "recommend", "autonomous"):
                    return self._json(400, {"error": f"invalid mode {mode!r}"})
                inc = app.inject_demo(scenario, mode)
                return self._json(201, inc.to_dict())
            parts = path.strip("/").split("/")
            if len(parts) == 4 and parts[:2] == ["api", "incidents"] \
                    and parts[3] == "approve":
                inc = app.approve(parts[2])
                return self._json(200 if inc else 404,
                                  inc.to_dict() if inc else {"error": "not found"})
            return self._json(404, {"error": "not found"})

    return Handler


def serve(host: str = "127.0.0.1", port: int = 8080,
          app: App | None = None) -> ThreadingHTTPServer:
    app = app or App()
    if host not in ("127.0.0.1", "localhost", "::1") and not app.api_token:
        raise ValueError(
            "refusing to bind non-loopback without an API token "
            "(set RELIABILITYOS_API_TOKEN)")
    return ThreadingHTTPServer((host, port), make_handler(app))
