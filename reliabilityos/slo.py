"""SLO / error-budget math. Pure functions over request counts or series."""
from __future__ import annotations


def availability(good: float, total: float) -> float:
    """Fraction of good events; 1.0 when there is no traffic."""
    if total <= 0:
        return 1.0
    return max(0.0, min(1.0, good / total))


def error_budget_remaining(good: float, total: float, target: float) -> float:
    """Fraction of the error budget left (1.0 = untouched, <0 = exhausted)."""
    if not 0.0 < target < 1.0:
        raise ValueError("SLO target must be in (0, 1)")
    allowed_errors = (1.0 - target) * total
    if allowed_errors <= 0:
        return 1.0
    actual_errors = total - good
    return 1.0 - actual_errors / allowed_errors


def burn_rate(good: float, total: float, target: float) -> float:
    """How fast budget is burning vs. sustainable (1.0 = exactly at budget).

    burn = observed error rate / allowed error rate.
    Multi-window alerting convention: >14.4 fast burn (1h), >6 slow (6h),
    >1 budget will exhaust before the window ends.
    """
    if not 0.0 < target < 1.0:
        raise ValueError("SLO target must be in (0, 1)")
    if total <= 0:
        return 0.0
    error_rate = (total - good) / total
    return error_rate / (1.0 - target)


def burn_alert_level(rate: float) -> str:
    """Classify a burn rate: none | slow | fast | critical."""
    if rate >= 14.4:
        return "critical"
    if rate >= 6.0:
        return "fast"
    if rate > 1.0:
        return "slow"
    return "none"


def slo_summary(good: float, total: float, target: float = 0.999) -> dict:
    rate = burn_rate(good, total, target)
    return {
        "target": target,
        "availability": availability(good, total),
        "error_budget_remaining": error_budget_remaining(good, total, target),
        "burn_rate": rate,
        "burn_alert": burn_alert_level(rate),
    }
