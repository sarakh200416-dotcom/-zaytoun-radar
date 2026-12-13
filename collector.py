"""Zaytoun Radar collector.
Fetches data and writes ../public/data.json, which the website reads.
Run:  py collector.py
Needs .env in this folder with CF_RADAR_TOKEN=... ABUSECH_AUTH_KEY=... and SHODAN_API_KEY=...
Live sources: Cloudflare Radar (attack traffic from Palestinian networks, Palestine's share of attacks as a target, outages), abuse.ch URLhaus (malicious links count),
Shodan (internet-facing hosts and exposed risky services in Palestine).
Only Palestine-based data is shown. Advisories and extra threat cards come from advisories.json and threats.json,
which an analyst writes by hand (see load_manual).
data.json holds only real values. A section with no source yet is empty (the page shows "No data available").
"""
import csv, io, json, os, sys, time, urllib.request, urllib.error, urllib.parse
try:  # use the Windows certificate store (fixes "unable to get local issuer certificate")
    import truststore
    truststore.inject_into_ssl()
except ImportError:
    pass
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "..", "public", "data.json")

def load_env(path):
    if not os.path.exists(path):   # on GitHub the keys come from environment variables instead
        print("No .env file; using environment variables")
        return
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ[k.strip()] = v.strip().strip('"').strip("'")

def upsert_metric(data, metric):
    for i, m in enumerate(data["metrics"]):
        if m["id"] == metric["id"]:
            data["metrics"][i] = metric
            return
    data["metrics"].append(metric)

# ---------- Cloudflare Radar ----------
def cf_get(path, **params):
    q = urllib.parse.urlencode({"format": "json", **params})
    req = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/radar/{path}?{q}",
        headers={"Authorization": "Bearer " + os.environ["CF_RADAR_TOKEN"]})
    with urllib.request.urlopen(req, timeout=60) as r:
        body = json.load(r)
    if not body.get("success"):
        raise RuntimeError(f"Cloudflare error: {body.get('errors')}")
    return body["result"]

def cloudflare_hourly():
    """Hourly layer 7 attack traffic coming FROM Palestinian networks (Radar's location filter is the source),
    last 7 days, 0-100 relative to that week's peak. Reaches the current hour."""
    res = cf_get("attacks/layer7/timeseries", location="PS", dateRange="7d", aggInterval="1h")
    series = next(v for v in res.values() if isinstance(v, dict) and "timestamps" in v)
    values = next(v for k, v in series.items() if k != "timestamps")
    return [(t[5:16].replace("T", " "), round(float(v) * 100)) for t, v in zip(series["timestamps"], values)]

def cloudflare_origin_rank():
    """Palestine's rank among countries as the SOURCE of layer 7 attack requests (7 days)."""
    res = cf_get("attacks/layer7/top/locations/origin", dateRange="7d", limit=200)
    rows = res["top_0"]
    row = next(r for r in rows if r.get("originCountryAlpha2") == "PS")
    return int(row["rank"]), len(rows)

def apply_cloudflare(data, hourly, origin_rank=None):
    extra_en = extra_ar = ""
    if origin_rank:
        extra_en = f" Palestine ranks {origin_rank[0]} of {origin_rank[1]} countries as a source."
        extra_ar = f" ترتيب فلسطين كمصدر: {origin_rank[0]} من {origin_rank[1]} دولة."
    data["trend"] = {
        "label": {"ar": "هجمات الطبقة 7 بالساعة، نسبة إلى ذروة الأسبوع (0–100)، بتوقيت UTC." + extra_ar,
                  "en": "Layer 7 attacks by hour, relative to the week's peak (0–100), UTC." + extra_en},
        "source": "Cloudflare Radar",
        "points": [{"date": d, "value": v} for d, v in hourly]}

def cloudflare_target_share():
    """Palestine's share of all layer 7 attack requests worldwide, counted by the target's billing country (7 days)."""
    res = cf_get("attacks/layer7/top/locations/target", dateRange="7d", limit=200)
    rows = res["top_0"]
    row = next(r for r in rows if r.get("targetCountryAlpha2") == "PS")
    return float(row["value"]), int(row["rank"]), len(rows)

def apply_target_share(data, share):
    value, rank, total = share
    upsert_metric(data, {
        "id": "attacks", "value": round(value, 3), "unit": "%", "change": None,
        "label": {"ar": f"نسبة الهجمات العالمية التي استهدفت مواقع مسجّلة في فلسطين على Cloudflare خلال آخر 7 أيام. المرتبة عالميًا: {rank} من {total} دولة",
                  "en": f"Palestine's share of worldwide web attacks on Cloudflare sites, 7 days (rank {rank} of {total})"},
        "source": "Cloudflare Radar"})

def cloudflare_outages():
    res = cf_get("annotations/outages", location="PS", dateRange="30d", limit=5)
    return res.get("annotations", [])

def apply_outages(data, annotations):
    cards = []
    for a in annotations:
        start = (a.get("startDate") or a.get("start_date") or "")[:10]
        desc = a.get("description") or a.get("scope") or "Internet outage or anomaly"
        cards.append({
            "id": "auto-outage-" + str(a.get("id", start)), "severity": "medium",
            "title": {"en": "Internet disruption in Palestine", "ar": "انقطاع أو اضطراب في الإنترنت في فلسطين"},
            "body": {"en": str(desc), "ar": str(desc)},
            "seen": start, "source": "Cloudflare Radar"})
    keep = [t for t in data.get("threats", []) if not str(t.get("id", "")).startswith("auto-outage-")]
    data["threats"] = cards + keep

# ---------- abuse.ch URLhaus ----------
URLHAUS_CACHE = os.path.join(HERE, "urlhaus_recent.csv")
URLHAUS_COLS = ["id", "dateadded", "url", "url_status", "threat", "tags", "link", "reporter"]
PS_KEYWORDS = ["palestine", "bankofpalestine", "palpay", "jawwal", "paltel", "hadara", "+970"]

def load_ps_domains():
    """Optional domains.json from Phase 4: {"government": [...], "education": [...], "banks": [...]}."""
    try:
        d = json.load(open(os.path.join(HERE, "domains.json"), encoding="utf-8"))
        return {x.lower() for lst in d.values() for x in lst}
    except (OSError, ValueError):
        return set()

PS_DOMAINS = load_ps_domains()

def urlhaus_rows():
    """One download per run; reused for 1 hour so repeated runs do not hit abuse.ch."""
    if os.path.exists(URLHAUS_CACHE) and time.time() - os.path.getmtime(URLHAUS_CACHE) < 3600:
        text = open(URLHAUS_CACHE, encoding="utf-8").read()
    else:
        key = os.environ["ABUSECH_AUTH_KEY"]
        req = urllib.request.Request(
            f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv",
            headers={"Auth-Key": key, "User-Agent": "zaytoun-radar/0.1"})
        with urllib.request.urlopen(req, timeout=120) as r:
            text = r.read().decode("utf-8", "replace")
        open(URLHAUS_CACHE, "w", encoding="utf-8").write(text)
    lines = [l for l in text.splitlines() if l.strip() and not l.startswith("#")]
    return [dict(zip(URLHAUS_COLS, r)) for r in csv.reader(io.StringIO("\n".join(lines)))]

def is_palestinian_url(u):
    u = u.lower()
    host = urlparse(u).hostname or ""
    return (host.endswith(".ps") or any(k in u for k in PS_KEYWORDS)
            or any(host == d or host.endswith("." + d) for d in PS_DOMAINS))

def apply_urlhaus(data, rows, today=None):
    """Counts matching URLs added in the last 7 days vs the 7 days before. Counts only; no URLs are stored."""
    today = today or datetime.now(timezone.utc).date()
    d7, d14 = str(today - timedelta(days=7)), str(today - timedelta(days=14))
    last = prev = 0
    for r in rows:
        if not is_palestinian_url(r["url"]):
            continue
        day = r["dateadded"][:10]
        if day >= d7: last += 1
        elif day >= d14: prev += 1
    change = round((last - prev) / prev * 100, 1) if prev else 0.0
    upsert_metric(data, {
        "id": "links", "value": last, "change": change,
        "label": {"ar": "روابط خبيثة وصفحات تصيّد جديدة (آخر 7 أيام)",
                  "en": "New malicious and phishing links (last 7 days)"},
        "source": "abuse.ch URLhaus"})

# ---------- Shodan ----------
HISTORY = os.path.join(HERE, "history.json")

def shodan_total():
    """Number of internet-facing hosts Shodan lists in Palestine. The count call uses no query credits."""
    q = urllib.parse.urlencode({"key": os.environ["SHODAN_API_KEY"], "query": "country:PS"})
    with urllib.request.urlopen("https://api.shodan.io/shodan/host/count?" + q, timeout=60) as r:
        return int(json.load(r)["total"])

def load_history():
    try:
        return json.load(open(HISTORY, encoding="utf-8"))
    except (OSError, ValueError):
        return {}

def apply_shodan(data, total, today=None):
    today = today or datetime.now(timezone.utc).date()
    hist = load_history()
    series = hist.setdefault("exposed", {})
    series[str(today)] = total
    for d in sorted(series)[:-60]:      # keep the last 60 days
        del series[d]
    json.dump(hist, open(HISTORY, "w", encoding="utf-8"), indent=1)
    # change vs the stored value closest to 7 days ago (between 5 and 9 days back); none if no history yet
    change = None
    for back in (7, 6, 8, 5, 9):
        old = series.get(str(today - timedelta(days=back)))
        if old:
            change = round((total - old) / old * 100, 1)
            break
    upsert_metric(data, {
        "id": "exposed", "value": total, "change": change,
        "label": {"ar": "مضيفون مكشوفون على الإنترنت في فلسطين (حسب Shodan)",
                  "en": "Internet-exposed hosts in Palestine, as indexed by Shodan"},
        "source": "Shodan"})

# ---------- Shodan: exposed risky services (threat cards) ----------
RISKY = [  # port, severity, name, why (en, ar). Exposed means reachable from the internet, not compromised.
    (23, "high", ("Telnet", "Telnet"),
     ("Telnet sends passwords as plain text and is a common botnet target. Exposed does not mean compromised.",
      "تلنت يرسل كلمات المرور كنص مكشوف وهو هدف شائع للشبكات الخبيثة. المكشوف لا يعني المخترق.")),
    (3389, "high", ("Remote Desktop (RDP)", "RDP"),
     ("Exposed RDP is a common way in for ransomware. Exposed does not mean compromised.",
      "خدمة RDP المكشوفة بوابة دخول شائعة لهجمات الفدية. المكشوف لا يعني المخترق.")),
    (445, "high", ("SMB file sharing", "SMB"),
     ("SMB should not face the internet. It has been used by wormable exploits. Exposed does not mean compromised.",
      "لا يجب أن تكون خدمة SMB مكشوفة على الإنترنت، وقد استُغلت في ثغرات ذات انتشار ذاتي. المكشوف لا يعني المخترق.")),
    (21, "medium", ("FTP", "FTP"),
     ("FTP sends logins unencrypted. Exposed does not mean compromised.",
      "بروتوكول FTP يرسل بيانات الدخول دون تشفير. المكشوف لا يعني المخترق.")),
]

def shodan_count(query):
    q = urllib.parse.urlencode({"key": os.environ["SHODAN_API_KEY"], "query": query})
    with urllib.request.urlopen("https://api.shodan.io/shodan/host/count?" + q, timeout=60) as r:
        return int(json.load(r)["total"])

def shodan_risky():
    out = []
    for port, *_ in RISKY:
        out.append((port, shodan_count(f"country:PS port:{port}")))
    return out

def apply_shodan_risky(data, counts, today=None):
    today = str(today or datetime.now(timezone.utc).date())
    cards = []
    by_port = {p: (sev, name, why) for p, sev, name, why in RISKY}
    for port, n in counts:
        if n <= 0:
            continue
        sev, name, why = by_port[port]
        cards.append({
            "id": f"auto-shodan-{port}", "severity": sev,
            "title": {"en": f"{name[0]} is exposed on {n:,} hosts in Palestine",
                      "ar": f"خدمة {name[1]} مكشوفة على {n:,} مضيفًا في فلسطين"},
            "body": {"en": why[0], "ar": why[1]},
            "source": "Shodan"})
    keep = [t for t in data.get("threats", []) if not str(t.get("id", "")).startswith("auto-shodan-")]
    data["threats"] = cards + keep

# ---------- Threat level (set by an analyst) ----------
def apply_threat_level(data):
    """No automatic rule: none of the free sources measures Palestine's own threat level.
    An analyst sets it in threat_level.json, for example:
      {"level": "guarded", "basis": {"ar": "...", "en": "..."}}      level: low | guarded | high | critical
    Without the file the page shows "No data available"."""
    try:
        t = json.load(open(os.path.join(HERE, "threat_level.json"), encoding="utf-8"))
        if t.get("level") in ("low", "guarded", "high", "critical"):
            data["threat_level"], data["threat_basis"] = t["level"], t.get("basis")
            return
    except (OSError, ValueError):
        pass
    data["threat_level"], data["threat_basis"] = None, None

# ---------- Items written by an analyst (Palestine-specific) ----------
def load_manual(name):
    """advisories.json / threats.json next to collector.py: a list of entries. Missing file means no entries."""
    try:
        items = json.load(open(os.path.join(HERE, name), encoding="utf-8"))
        return items if isinstance(items, list) else []
    except (OSError, ValueError):
        return []

def apply_manual(data):
    data["advisories"] = sorted(load_manual("advisories.json"), key=lambda a: a.get("date", ""), reverse=True)
    auto = [t for t in data.get("threats", []) if str(t.get("id", "")).startswith("auto-")]
    data["threats"] = auto + load_manual("threats.json")

# ---------- main ----------
def _m(id, ar, en, source):
    return {"id": id, "value": None, "change": None, "label": {"ar": ar, "en": en}, "source": source}

# Empty starting point. Nothing here is sample data. A section with no source stays empty
# and the page shows "No data available" for it.
DEFAULT_DATA = {
    "sample": False,
    "updated": None,
    "threat_level": None,
    "threat_basis": None,
    "metrics": [
        _m("stealer", "حواسيب مصابة ببرمجيات سرقة البيانات", "Computers infected with infostealers", "Hudson Rock"),
        _m("creds", "حسابات مسرّبة لمؤسسات فلسطينية", "Leaked accounts of Palestinian organisations", "Hudson Rock"),
        _m("links", "روابط خبيثة وصفحات تصيّد جديدة (آخر 7 أيام)", "New malicious and phishing links (last 7 days)", "abuse.ch URLhaus"),
        _m("exposed", "مضيفون مكشوفون على الإنترنت في فلسطين (حسب Shodan)", "Internet-exposed hosts in Palestine, as indexed by Shodan", "Shodan"),
        _m("attacks", "نسبة الهجمات العالمية التي استهدفت مواقع مسجّلة في فلسطين على Cloudflare خلال آخر 7 أيام", "Palestine's share of worldwide web attacks on Cloudflare sites, 7 days", "Cloudflare Radar"),
    ],
    "trend": {"label": {"ar": "هجمات الطبقة 7 بالساعة، نسبة إلى ذروة الأسبوع (0–100)، بتوقيت UTC.", "en": "Layer 7 attacks by hour, relative to the week's peak (0–100), UTC."},
              "source": "Cloudflare Radar", "points": []},
    "sectors": {"source": "Hudson Rock", "items": []},
    "threats": [],
    "advisories": [],
    "live": [],
    "stale": [],
}
ORDER = {m["id"]: i for i, m in enumerate(DEFAULT_DATA["metrics"])}

# ---------- Collection dates ----------
# Every timestamp is stored in UTC (ISO 8601). index.html shows it in Palestine time (Asia/Gaza).
# A source that fails keeps the "updated" value from its last successful run.
METRIC_OF = {"cloudflare_target": "attacks", "abusech": "links", "shodan": "exposed"}

def now_utc():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def mark_source(data, name, ok, ts):
    """On success: stamp the items this source fills with the collection time. On failure: flag them stale and leave their date alone."""
    if name in METRIC_OF:
        items = [m for m in data["metrics"] if m["id"] == METRIC_OF[name]]
    elif name == "cloudflare":
        items = [data["trend"]]
    elif name == "shodan_exposure":
        items = [t for t in data["threats"] if str(t.get("id", "")).startswith("auto-shodan-")]
    elif name == "cloudflare_outages":
        items = [t for t in data["threats"] if str(t.get("id", "")).startswith("auto-outage-")]
    else:
        items = []
    for it in items:
        if ok:
            it["updated"], it["stale"] = ts, False
        else:
            it["stale"] = True
    if ok:
        data.setdefault("sources_updated", {})[name] = ts

RETIRED = {"cisa", "cloudflare_industries"}   # sources removed because their data is not Palestine-specific

def load_data():
    """Previous data.json (so a failed source keeps yesterday's values), with empty sections filled in.
    A file marked sample is discarded."""
    try:
        d = json.load(open(DATA, encoding="utf-8"))
    except (OSError, ValueError):
        d = {}
    if d.get("sample"):
        d = {}
    for k, v in DEFAULT_DATA.items():
        if not d.get(k) and k not in ("sample", "updated", "threat_level"):
            d[k] = json.loads(json.dumps(v))
    d["sample"] = False
    if (d.get("sectors") or {}).get("source") == "Cloudflare Radar":
        d["sectors"] = json.loads(json.dumps(DEFAULT_DATA["sectors"]))
    d["live"] = [k for k in d.get("live", []) if k not in RETIRED]
    d["advisories"] = [a for a in d.get("advisories", []) if not str(a.get("id", "")).startswith("auto-kev-")]
    d.setdefault("updated", None)
    d.setdefault("sources_updated", {})
    d.setdefault("threat_level", None)
    d.setdefault("threat_basis", None)
    have = {m["id"] for m in d["metrics"]}
    for m in DEFAULT_DATA["metrics"]:
        if m["id"] not in have:
            d["metrics"].append(json.loads(json.dumps(m)))
    return d

def _safe(fn):
    """Optional extra figure: if it fails, the main figure is still shown."""
    try:
        return fn()
    except Exception as e:
        print("   (optional figure skipped:", e, ")")
        return None

def main():
    load_env(os.path.join(HERE, ".env"))
    data = load_data()
    live, stale = set(data.get("live", [])), set()
    succeeded = 0
    for name, run in (("cloudflare", lambda: apply_cloudflare(data, cloudflare_hourly(), _safe(cloudflare_origin_rank))),
                      ("cloudflare_target", lambda: apply_target_share(data, cloudflare_target_share())),
                      ("cloudflare_outages", lambda: apply_outages(data, cloudflare_outages())),
                      ("abusech", lambda: apply_urlhaus(data, urlhaus_rows())),
                      ("shodan", lambda: apply_shodan(data, shodan_total())),
                      ("shodan_exposure", lambda: apply_shodan_risky(data, shodan_risky()))):
        try:
            run()
            ts = now_utc()                      # collection time of this source
            mark_source(data, name, True, ts)
            succeeded += 1
            live.add(name)
            print(name + ": OK")
        except Exception as e:  # keep the previous values and their old dates, mark stale, carry on
            mark_source(data, name, False, None)
            stale.add(name)
            print(name + ": FAILED, keeping previous values:", e)
    apply_manual(data)
    apply_threat_level(data)
    data["metrics"].sort(key=lambda m: ORDER.get(m["id"], 99))
    data["live"], data["stale"] = sorted(live), sorted(stale)
    if succeeded:                                   # "updated" moves only when something was really refreshed
        data["updated"] = max(data["sources_updated"].values())
    os.makedirs(os.path.dirname(DATA), exist_ok=True)
    tmp = DATA + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.replace(tmp, DATA)
    print("Wrote", os.path.normpath(DATA))
    return 1 if stale else 0

if __name__ == "__main__":
    sys.exit(main())
