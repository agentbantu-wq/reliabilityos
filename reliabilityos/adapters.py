"""Telemetry adapters: Prometheus, Kubernetes, Alertmanager, OpenTelemetry.

Real HTTP APIs via urllib with injectable transports so tests never need a
network. NOTE (M1 honesty): these are implemented against the documented
APIs but UNVERIFIED against live endpoints — the build VM has no cluster.
"""
from __future__ import annotations

import hashlib
import json
import os
import urllib.parse
import urllib.request
from typing import Any, Callable

from .redaction import redact

Transport = Callable[..., Any]


def _http(method: str, url: str, headers: dict | None = None,
          body: bytes | None = None, timeout: float = 10.0) -> Any:
    req = urllib.request.Request(url, data=body, method=method,
                                 headers=headers or {})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310
        raw = resp.read()
    try:
        return json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return raw.decode("utf-8", "replace")


class PrometheusClient:
    """Prometheus HTTP API client (instant + range queries)."""

    def __init__(self, base_url: str = "http://localhost:9090",
                 transport: Transport | None = None):
        self.base_url = base_url.rstrip("/")
        self.transport = transport or _http

    def query(self, promql: str) -> list[dict]:
        """Instant query -> list of {metric: labels, value: float}."""
        url = f"{self.base_url}/api/v1/query?" + urllib.parse.urlencode(
            {"query": promql})
        return self._parse_vector(self.transport("GET", url))

    def query_range(self, promql: str, start: float, end: float,
                    step: str = "60s") -> list[dict]:
        url = f"{self.base_url}/api/v1/query_range?" + urllib.parse.urlencode(
            {"query": promql, "start": start, "end": end, "step": step})
        data = self.transport("GET", url)
        self._check(data)
        out = []
        for series in data["data"]["result"]:
            out.append({"metric": series.get("metric", {}),
                        "values": [(float(t), float(v))
                                   for t, v in series.get("values", [])]})
        return out

    @staticmethod
    def _check(data: Any) -> None:
        if not isinstance(data, dict) or data.get("status") != "success":
            raise ValueError(f"prometheus error: {redact(str(data))[:200]}")

    def _parse_vector(self, data: Any) -> list[dict]:
        self._check(data)
        result = data["data"]["result"]
        if data["data"].get("resultType") == "scalar":
            return [{"metric": {}, "value": float(result[1])}]
        return [{"metric": s.get("metric", {}),
                 "value": float(s["value"][1])} for s in result]


class KubernetesClient:
    """Kubernetes API client. Token from env, never logged."""

    def __init__(self, base_url: str = "https://kubernetes.default.svc",
                 token: str | None = None, transport: Transport | None = None):
        self.base_url = base_url.rstrip("/")
        self._token = token if token is not None else os.environ.get("K8S_TOKEN", "")
        self.transport = transport or _http

    def _call(self, method: str, path: str, body: dict | None = None,
              content_type: str = "application/json") -> Any:
        headers = {"Accept": "application/json", "Content-Type": content_type}
        if self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        payload = json.dumps(body).encode() if body is not None else None
        return self.transport(method, f"{self.base_url}{path}", headers, payload)

    def list_pods(self, namespace: str = "default") -> list[dict]:
        data = self._call("GET", f"/api/v1/namespaces/{namespace}/pods")
        return data.get("items", [])

    def list_events(self, namespace: str = "default") -> list[dict]:
        data = self._call("GET", f"/api/v1/namespaces/{namespace}/events")
        return data.get("items", [])

    def pod_logs(self, namespace: str, pod: str, tail: int = 200) -> str:
        data = self._call(
            "GET", f"/api/v1/namespaces/{namespace}/pods/{pod}/log?tailLines={tail}")
        return redact(data if isinstance(data, str) else json.dumps(data))

    def rollout_restart(self, namespace: str, deployment: str,
                        restarted_at: str) -> Any:
        """kubectl rollout restart equivalent: patch pod-template annotation."""
        patch = {"spec": {"template": {"metadata": {"annotations": {
            "reliabilityos.io/restartedAt": restarted_at}}}}}
        return self._call(
            "PATCH",
            f"/apis/apps/v1/namespaces/{namespace}/deployments/{deployment}",
            patch, "application/strategic-merge-patch+json")

    def scale(self, namespace: str, deployment: str, replicas: int) -> Any:
        return self._call(
            "PATCH",
            f"/apis/apps/v1/namespaces/{namespace}/deployments/{deployment}/scale",
            {"spec": {"replicas": replicas}},
            "application/strategic-merge-patch+json")


def alert_fingerprint(labels: dict) -> str:
    """Stable dedupe fingerprint from alert labels."""
    key = "|".join(f"{k}={labels[k]}" for k in sorted(labels))
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def parse_alertmanager(payload: dict) -> list[dict]:
    """Alertmanager webhook v4 payload -> normalized alerts with fingerprints."""
    alerts = []
    for a in payload.get("alerts", []):
        labels = a.get("labels", {})
        alerts.append({
            "alertname": labels.get("alertname", "unknown"),
            "service": labels.get("service") or labels.get("job") or "unknown",
            "severity": labels.get("severity", "warning"),
            "status": a.get("status", "firing"),
            "summary": redact(a.get("annotations", {}).get("summary", "")),
            "labels": labels,
            "fingerprint": a.get("fingerprint") or alert_fingerprint(labels),
            "starts_at": a.get("startsAt", ""),
        })
    return alerts


def dedupe_alerts(alerts: list[dict], seen: set[str]) -> list[dict]:
    """Drop alerts whose fingerprint was already seen (mutates `seen`)."""
    fresh = []
    for a in alerts:
        if a["fingerprint"] in seen:
            continue
        seen.add(a["fingerprint"])
        fresh.append(a)
    return fresh


def parse_otel_logs(payload: dict) -> list[dict]:
    """OTLP/JSON log export -> [{service, severity, body}] (redacted)."""
    out = []
    for rl in payload.get("resourceLogs", []):
        attrs = {a["key"]: a.get("value", {}).get("stringValue", "")
                 for a in rl.get("resource", {}).get("attributes", [])}
        for sl in rl.get("scopeLogs", []):
            for rec in sl.get("logRecords", []):
                body = rec.get("body", {}).get("stringValue", "")
                out.append({"service": attrs.get("service.name", "unknown"),
                            "severity": rec.get("severityText", ""),
                            "body": redact(body)})
    return out


def parse_otel_traces(payload: dict) -> list[dict]:
    """OTLP/JSON trace export -> [{service, name, status}] spans."""
    out = []
    for rs in payload.get("resourceSpans", []):
        attrs = {a["key"]: a.get("value", {}).get("stringValue", "")
                 for a in rs.get("resource", {}).get("attributes", [])}
        for ss in rs.get("scopeSpans", []):
            for span in ss.get("spans", []):
                out.append({"service": attrs.get("service.name", "unknown"),
                            "name": span.get("name", ""),
                            "status": span.get("status", {}).get("code", 0)})
    return out


def _normalized(source: str, alertname: str, service: str, severity: str,
                status: str, summary: str, ext_id: str = "",
                starts_at: str = "") -> dict:
    """One normalized alert shape for every source (Alertmanager's shape)."""
    labels = {"alertname": alertname, "service": service, "source": source}
    return {
        "alertname": alertname or "unknown",
        "service": service or "unknown",
        "severity": severity or "warning",
        "status": status,  # firing | acknowledged | resolved
        "summary": redact(summary or ""),
        "labels": labels,
        "source": source,
        "fingerprint": (alert_fingerprint({"source": source, "id": ext_id})
                        if ext_id else alert_fingerprint(labels)),
        "starts_at": starts_at or "",
    }


_PD_STATUS = {"incident.triggered": "firing",
              "incident.acknowledged": "acknowledged",
              "incident.resolved": "resolved",
              "incident.reassigned": "firing",
              "incident.escalated": "firing"}


def parse_pagerduty(payload: dict) -> list[dict]:
    """PagerDuty webhook v3 (event) and v2 (messages) -> normalized alerts.

    Implemented against documented payload shapes; UNVERIFIED against a
    live PagerDuty account (no credentials). Only firing alerts create
    incidents downstream; acknowledged/resolved are returned, not dropped,
    so callers can close/track them.
    """
    out = []
    events = []
    if isinstance(payload.get("event"), dict):
        events = [payload["event"]]
    for m in payload.get("messages", []):
        events.append({"event_type": "incident." + str(
            m.get("type", "")).replace("incident_", ""),
            "data": m.get("incident", {})})
    for e in events:
        d = e.get("data", {}) or {}
        svc = d.get("service", {}) or {}
        out.append(_normalized(
            "pagerduty", d.get("title", "PagerDuty incident"),
            svc.get("summary") or svc.get("name") or "unknown",
            "critical" if d.get("urgency") == "high" else "warning",
            _PD_STATUS.get(e.get("event_type", ""), "firing"),
            d.get("title", ""), str(d.get("id", "")),
            d.get("created_at", "")))
    return out


_OG_STATUS = {"create": "firing", "acknowledge": "acknowledged",
              "close": "resolved", "open": "firing", "closed": "resolved"}


def parse_opsgenie(payload: dict) -> list[dict]:
    """Opsgenie webhook (action+alert) and API alert object -> normalized.

    P1/P2 map to critical. UNVERIFIED against a live Opsgenie account.
    """
    alert = payload.get("alert") or payload
    if not isinstance(alert, dict) or not alert.get("message"):
        return []
    action = str(payload.get("action") or alert.get("status") or "open")
    priority = str(alert.get("priority", "")).upper()
    return [_normalized(
        "opsgenie", alert["message"],
        alert.get("source") or alert.get("entity") or "unknown",
        "critical" if priority in ("P1", "P2") else "warning",
        _OG_STATUS.get(action.lower(), "firing"),
        alert["message"],
        str(alert.get("alertId") or alert.get("tinyId")
            or alert.get("alias") or ""),
        str(alert.get("createdAt") or ""))]


def parse_sentry(payload: dict) -> list[dict]:
    """Sentry issue/event webhooks -> normalized alerts.

    Sentry's open status is literally "unresolved" — status matching is
    exact, never substring ("unresolved" contains "resolved").
    UNVERIFIED against a live Sentry account.
    """
    data = payload.get("data", {}) or {}
    issue = data.get("issue")
    event = data.get("event")
    if issue:
        project = issue.get("project") or {}
        service = (project.get("slug") or project.get("name")
                   if isinstance(project, dict) else str(project))
        status = {"unresolved": "firing", "resolved": "resolved",
                  "ignored": "acknowledged"}.get(
                      str(issue.get("status", "unresolved")), "firing")
        return [_normalized(
            "sentry", issue.get("title", "Sentry issue"),
            service or issue.get("culprit") or "unknown",
            "critical" if issue.get("level") in ("fatal", "error")
            else "warning",
            status, issue.get("culprit", ""), str(issue.get("id", "")),
            str(issue.get("firstSeen") or ""))]
    if event:
        return [_normalized(
            "sentry", event.get("title", "Sentry event"),
            event.get("culprit") or event.get("platform") or "unknown",
            "critical" if event.get("level") in ("fatal", "error")
            else "warning",
            "firing", event.get("title", ""), str(event.get("event_id", "")),
            str(event.get("timestamp") or ""))]
    return []


def build_slack_payload(title: str, service: str, severity: str,
                        state: str, summary: str = "",
                        remediation: str = "") -> dict:
    """Slack incoming-webhook payload (Block Kit). Approval stays in
    ReliabilityOS — Slack is notification-only until interactive actions
    are wired with signed request verification."""
    text = f"[{severity}] {title} ({service}) — {state}"
    blocks = [{"type": "header",
               "text": {"type": "plain_text", "text": redact(title)[:150]}},
              {"type": "section", "text": {"type": "mrkdwn", "text": redact(
                  f"*Service:* {service}  *Severity:* {severity}  "
                  f"*State:* {state}"
                  + (f"\n{summary}" if summary else "")
                  + (f"\n*Proposed remediation:* {remediation}"
                     if remediation else ""))}}]
    return {"text": redact(text), "blocks": blocks}


def send_slack_notification(webhook_url: str, payload: dict,
                            transport: Transport | None = None) -> Any:
    """POST to a Slack incoming webhook. URL is a secret: never logged,
    https only. UNVERIFIED against live Slack (no workspace webhook)."""
    if not webhook_url.startswith("https://"):
        raise ValueError("slack webhook url must be https")
    return (transport or _http)(
        "POST", webhook_url, {"Content-Type": "application/json"},
        json.dumps(payload).encode())
