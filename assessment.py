"""Automatic national threat assessment for Zaytoun Radar (score 0-100).

Only fresh, verified signals are scored. A missing signal is left out, never counted as zero.
Thresholds and weights are judgment calls, not a validated standard: recalibrate after about 12 weeks of data.
"""
from datetime import datetime, timedelta, timezone
from statistics import median

VERSION = 1
MIN_COVERAGE = 60          # total weight that must be available before a score is shown
GOOD_COVERAGE = 80         # below this the score is labelled "limited confidence"
ACTIVITY = ("urlhaus", "cloudflare")   # at least one must be present: these describe current activity
INCIDENT_DAYS = 14
FLOORS = {"medium": 20, "high": 45, "critical": 70}
LEVELS = ((70, "critical"), (45, "high"), (20, "guarded"), (0, "low"))

# id: (weight, source name in the collector, maximum age in hours, bands [upper limit, points]; None = anything above)
INDICATORS = {
    "urlhaus":    (40, "abusech",           24, [[0, 0], [1, 25], [3, 50], [9, 75], [None, 100]]),           # hostnames
    "cloudflare": (30, "cloudflare_target", 24, [[1.25, 0], [1.5, 25], [2, 50], [3, 75], [None, 100]]),      # x usual
    "hudsonrock": (20, "hudsonrock",        48, [[0.5, 0], [1, 25], [2.5, 50], [5, 75], [None, 100]]),       # % per week
    "shodan":     (10, "shodan_exposure",   24, [[5, 0], [10, 25], [20, 50], [35, 75], [None, 100]]),        # % above usual
}
MIN_BASELINE_WEEKS = 3     # Cloudflare: earlier weeks needed
MIN_BASELINE_DAYS = 14     # Shodan: earlier days needed


def points(value, bands):
    for upper, p in bands:
        if upper is None or value <= upper:
            return p


def level_of(score):
    return next(name for low, name in LEVELS if score >= low)


def _freshness_problem(data, source, max_hours, now):
    if source in data.get("stale", []):
        return "failed"
    ts = data.get("sources_updated", {}).get(source)
    if not ts:
        return "never"
    if now - datetime.fromisoformat(ts) > timedelta(hours=max_hours):
        return "old"
    return None


def _measure(key, data, history, today):
    """(value to score, extra details, None) or (None, None, reason code)."""
    signals = data.get("signals", {})
    if key == "urlhaus":
        s = signals.get("urlhaus")
        return (s["hosts"], {}, None) if s else (None, None, "no_data")
    if key == "cloudflare":
        s = signals.get("cloudflare")
        if not s:
            return None, None, "no_data"
        base = s.get("baseline") or []
        if len(base) < MIN_BASELINE_WEEKS or median(base) <= 0:
            return None, None, "no_baseline"
        return round(s["share"] / median(base), 3), {"current": s["share"], "usual": median(base)}, None
    if key == "hudsonrock":
        m = next((m for m in data.get("metrics", []) if m.get("id") == "creds"), {})
        if m.get("value") is None or m.get("origin") != "zr-hudsonrock":
            return None, None, "no_data"
        if m.get("change") is None:
            return None, None, "no_baseline"
        return m["change"], {}, None
    s = signals.get("shodan")
    if not s:
        return None, None, "no_data"
    first = str(today - timedelta(days=28))
    base = [v for d, v in history.get("risky", {}).items() if first <= d < str(today)]
    if len(base) < MIN_BASELINE_DAYS or median(base) <= 0:
        return None, None, "no_baseline"
    return round((s["total"] / median(base) - 1) * 100, 1), {"current": s["total"], "usual": median(base)}, None


def confirmed_incidents(advisories, today):
    """Only entries an analyst marked confirmed, with a reference link, dated within the last 14 days."""
    first = str(today - timedelta(days=INCIDENT_DAYS))
    return [a for a in advisories
            if a.get("confirmed_incident") is True and str(a.get("reference", "")).startswith("https://")
            and a.get("severity") in FLOORS and first <= str(a.get("date", "")) <= str(today)]


def assess(data, history, now=None):
    now = now or datetime.now(timezone.utc)
    today = now.date()
    rows = []
    for key, (weight, source, max_hours, bands) in INDICATORS.items():
        row = {"id": key, "weight": weight, "bands": bands, "included": False,
               "updated": data.get("sources_updated", {}).get(source)}
        reason = _freshness_problem(data, source, max_hours, now)
        if not reason:
            value, extra, reason = _measure(key, data, history, today)
        if reason:
            row["reason"] = reason
        else:
            row.update(included=True, value=value, points=points(value, bands), **extra)
        rows.append(row)

    used = [r for r in rows if r["included"]]
    coverage = sum(r["weight"] for r in used)
    enough = coverage >= MIN_COVERAGE and any(r["id"] in ACTIVITY for r in used)
    weighted = int(sum(r["weight"] * r["points"] for r in used) / coverage + 0.5) if enough else None
    incidents = confirmed_incidents(data.get("advisories", []), today)
    floor = max((FLOORS[a["severity"]] for a in incidents), default=None)
    score = max((x for x in (weighted, floor) if x is not None), default=None)
    return {
        "version": VERSION, "assessed_at": now.isoformat(timespec="seconds"),
        "status": "insufficient" if score is None else "ok",
        "score": score, "level": None if score is None else level_of(score),
        "weighted_score": weighted, "coverage": coverage, "min_coverage": MIN_COVERAGE,
        "confidence": None if score is None else ("good" if enough and coverage >= GOOD_COVERAGE else "limited"),
        "incidents": len(incidents), "floor": floor, "indicators": rows,
    }
