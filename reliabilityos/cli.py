"""CLI: `python3 -m reliabilityos demo|serve`."""
from __future__ import annotations

import argparse

from .agents import AGENT_REGISTRY, AgentContext, Orchestrator
from .models import ExecutionMode, Incident
from .providers import DemoProvider
from .server import serve
from .store import Store


def _run_scenario(scenario: str, mode: ExecutionMode, approve: bool) -> Incident:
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
                   mode=mode, fingerprint=f"demo-{scenario}")
    store = Store()
    orch = Orchestrator()
    ctx = orch.investigate(inc, provider)
    print(f"\n=== {title} | mode={mode.value} | SYNTHETIC DEMO DATA ===")
    print("-- Evidence (facts) --")
    for e in inc.evidence:
        print(f"  [{e.kind}/{e.source}] {e.summary}")
    top = inc.top_hypothesis
    print("-- RCA (hypothesis) --")
    if top:
        print(f"  {top.title} — confidence {top.confidence:.0%} "
              f"({len(top.evidence_ids)} evidence items)")
        print(f"  {top.cause}")
    if inc.remediation:
        a = inc.remediation
        print(f"-- Remediation proposed: {a.kind} on {a.target} "
              f"(risk={a.risk}) — {a.description}")
    resolved = orch.authorize_and_execute(ctx, approved=False)
    print(f"-- Authorization without approval: state={inc.state.value} "
          f"remediation={inc.remediation.status if inc.remediation else 'none'} "
          f"resolved={resolved}")
    if approve and inc.state.value == "awaiting_approval":
        ctx.log("user", "approval granted (demo)")
        resolved = orch.authorize_and_execute(ctx, approved=True)
        print(f"-- After approval: state={inc.state.value} "
              f"remediation={inc.remediation.status} resolved={resolved}")
        health = provider.health(inc.service)
        print(f"-- Verification: healthy={health['healthy']} "
              f"error_rate={health['error_rate']:.1%} "
              f"restarts_rising={health['restarts_rising']}")
    if not inc.postmortem:
        AGENT_REGISTRY["postmortem-generation"].run(ctx)
    store.save_incident(inc)
    store.append_audit(ctx.audit)
    print(f"-- Audit trail: {len(store.audit_for(inc.id))} events recorded")
    print("-- Postmortem (first lines) --")
    print("\n".join("  " + ln for ln in inc.postmortem.splitlines()[:8]))
    return inc


def demo() -> int:
    print("ReliabilityOS Milestone 1 demo — full incident lifecycle, "
          "synthetic environment, $0 cost")
    inc = _run_scenario("crashloop", ExecutionMode.RECOMMEND, approve=True)
    assert inc.state.value == "resolved", inc.state
    obs = _run_scenario("crashloop", ExecutionMode.OBSERVE, approve=False)
    assert obs.state.value == "observed" and obs.remediation.status == "blocked"
    print("\nObserve mode correctly REFUSED execution (analysis only).")
    oom = _run_scenario("oom", ExecutionMode.RECOMMEND, approve=True)
    assert oom.state.value == "resolved"
    assert oom.top_hypothesis.remediation_kind == "raise_memory_limit"
    print("\nOOM variant produced a different RCA + remediation from "
          "different evidence (no hardcoded answer).")
    pool = _run_scenario("dbpool", ExecutionMode.RECOMMEND, approve=True)
    assert pool.state.value == "resolved"
    assert pool.top_hypothesis.remediation_kind == "increase_db_connection_pool"
    print("\nDB pool variant: third distinct RCA + remediation; tracing "
          "and SLO agents contributed evidence.")
    cert = _run_scenario("certexpiry", ExecutionMode.RECOMMEND, approve=True)
    assert cert.state.value == "resolved"
    assert cert.top_hypothesis.remediation_kind == "renew_certificate"
    assert any(e.kind == "security" for e in cert.evidence)
    print("\nCert-expiry variant: fourth distinct RCA + remediation; "
          "security agent contributed expiry/auto-renewal findings.")
    dep = _run_scenario("dependency", ExecutionMode.RECOMMEND, approve=True)
    assert dep.state.value == "resolved"
    assert dep.top_hypothesis.remediation_kind == \
        "enable_dependency_circuit_breaker"
    assert any(e.kind == "cost" for e in dep.evidence)
    print("\nDependency variant: fifth distinct RCA + remediation; "
          "cost agent contributed read-only savings findings.")
    az = _run_scenario("azdegraded", ExecutionMode.RECOMMEND, approve=True)
    assert az.state.value == "resolved"
    assert az.top_hypothesis.remediation_kind == \
        "shift_traffic_to_healthy_azs"
    assert any(e.kind == "cloud" for e in az.evidence)
    print("\nAZ-degraded variant: sixth distinct RCA + remediation; "
          "cloud agent contributed AZ-impairment findings.")
    cpu = _run_scenario("cputhrottle", ExecutionMode.RECOMMEND, approve=True)
    assert cpu.state.value == "resolved"
    assert cpu.top_hypothesis.remediation_kind == "raise_cpu_limit"
    assert any(e.kind == "slo" and "critical" in e.summary
               for e in cpu.evidence)
    print("\nCPU-throttle variant: seventh distinct RCA + remediation; "
          "SLO agent reported critical error-budget burn.")
    mig = _run_scenario("schemamigration", ExecutionMode.RECOMMEND,
                        approve=True)
    assert mig.state.value == "resolved"
    assert mig.top_hypothesis.remediation_kind == "forward_fix_deployment"
    assert mig.remediation.risk == "high"
    print("\nSchema-migration variant: eighth distinct RCA; rollback "
          "ruled unsafe by evidence, forward-fix (high risk) executed "
          "only after approval.")
    disk = _run_scenario("diskfull", ExecutionMode.RECOMMEND,
                         approve=True)
    assert disk.state.value == "resolved"
    assert disk.top_hypothesis.remediation_kind == \
        "purge_rotated_logs_and_fix_retention"
    assert disk.remediation.risk == "high"
    print("\nDisk-full variant: ninth distinct RCA; PVC saturated by "
          "rotated logs with retention disabled — purge of verified, "
          "past-retention rotated logs + retention fix (high risk), "
          "never PVC deletion.")
    print("\nDEMO OK: detect -> investigate -> diagnose -> recommend -> "
          "approve -> execute -> verify -> postmortem")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="reliabilityos")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo", help="run the CrashLoopBackOff lifecycle demo")
    s = sub.add_parser("serve", help="run the HTTP API + command page")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    args = p.parse_args(argv)
    if args.cmd == "demo":
        return demo()
    import os
    try:
        server = serve(args.host, args.port)
    except ValueError as exc:
        print(f"error: {exc}")
        return 2
    auth = "bearer-token auth ON" if os.environ.get(
        "RELIABILITYOS_API_TOKEN") else "no API token (loopback dev only)"
    print(f"ReliabilityOS listening on http://{args.host}:{args.port} ({auth})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
