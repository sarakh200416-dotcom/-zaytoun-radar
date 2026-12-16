"""Zaytoun Radar collector.
Fetches data and writes ../public/data.json, which the website reads.
Run:  py collector.py
Needs .env in this folder with CF_RADAR_TOKEN=... ABUSECH_AUTH_KEY=... and SHODAN_API_KEY=...
Sources: Cloudflare Radar (30-day daily attack activity from Palestinian networks, Palestine's share of attacks as a target, outages),
abuse.ch URLhaus (malicious links count), Shodan (internet-facing hosts and exposed services in Palestine),
Hudson Rock free lookup (employee and customer accounts found in infostealer logs, for the domains in domains.json, by sector).
Data is collected on a schedule (every 6 hours on GitHub). It is periodic, not real time.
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

import assessment

HERE = os.path.dirname(os.path.abspath(__file__))

class Skip(Exception):
    """A source that has nothing to do this run (not configured, or refreshed recently). Not a failure."""
PUBLIC = os.path.join(HERE, "..", "public")     # local layout; the GitHub repository keeps data.json next to this file
DATA = os.path.join(PUBLIC if os.path.isdir(PUBLIC) else HERE, "data.json")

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

def cloudflare_daily():
    """Daily layer 7 attack activity coming FROM Palestinian networks (Radar's location filter is the source), last 30 days.
    Values are Cloudflare's own, unchanged: relative numbers where 1.0 is the busiest day in the period (MIN0_MAX).
    They are not attack counts. Returns ([(YYYY-MM-DD, value), ...], normalization)."""
    res = cf_get("attacks/layer7/timeseries", location="PS", dateRange="30d", aggInterval="1d")
    series = next(v for v in res.values() if isinstance(v, dict) and "timestamps" in v)
    values = next(v for k, v in series.items() if k != "timestamps")
    pts = [(t[:10], float(v)) for t, v in zip(series["timestamps"], values)]
    if len(pts) < 14:
        raise RuntimeError(f"Cloudflare returned only {len(pts)} daily points")
    return pts, (res.get("meta") or {}).get("normalization")

def cloudflare_origin_rank():
    """Palestine's rank among countries as the SOURCE of layer 7 attack requests (7 days)."""
    res = cf_get("attacks/layer7/top/locations/origin", dateRange="7d", limit=200)
    rows = res["top_0"]
    row = next(r for r in rows if r.get("originCountryAlpha2") == "PS")
    return int(row["rank"]), len(rows)

def apply_cloudflare(data, daily, origin_rank=None):
    pts, norm = daily
    extra_en = extra_ar = ""
    if origin_rank:
        extra_en = f" Palestine ranks {origin_rank[0]} of {origin_rank[1]} countries as a source of attacks."
        extra_ar = f" ترتيب فلسطين كمصدر للهجمات: {origin_rank[0]} من {origin_rank[1]} دولة."
    data["trend"] = {
        "label": {"ar": "قيم يومية نسبية من Cloudflare (1 = أكثر الأيام نشاطًا في الفترة). هي ليست أعداد هجمات. الأيام بتوقيت UTC. تخص الهجمات الصادرة من الشبكات الفلسطينية، لا الهجمات على مواقع فلسطينية." + extra_ar,
                  "en": "Daily values from Cloudflare, relative to the busiest day in the period (1 = busiest). They are not attack counts. Days are UTC. This is traffic leaving Palestinian networks, not attacks on Palestinian sites." + extra_en},
        "source": "Cloudflare Radar", "normalization": norm,
        "points": [{"date": d, "value": v} for d, v in pts]}
    # Week-over-week figure from the same returned values: mean of the last 7 days vs the 7 days before.
    vals = [v for _, v in pts]
    last7, prev7 = sum(vals[-7:]) / 7, sum(vals[-14:-7]) / 7
    upsert_metric(data, {
        "id": "attack_trend", "value": round(last7, 3), "unit": "",
        "change": round((last7 - prev7) / prev7 * 100, 1) if prev7 > 0 else None,
        "label": {"ar": "متوسط نشاط الهجمات الصادرة من الشبكات الفلسطينية، آخر 7 أيام (قيمة نسبية من Cloudflare، 1 = أعلى يوم في 30 يومًا)",
                  "en": "Average attack activity from Palestinian networks, last 7 days (Cloudflare relative value, 1 = busiest day in 30 days)"},
        "source": "Cloudflare Radar"})

def cloudflare_target_share():
    """Palestine's share of all layer 7 attack requests worldwide, counted by the target's billing country (7 days)."""
    res = cf_get("attacks/layer7/top/locations/target", dateRange="7d", limit=200)
    rows = res["top_0"]
    row = next(r for r in rows if r.get("targetCountryAlpha2") == "PS")
    return float(row["value"]), int(row["rank"]), len(rows)

def cloudflare_target_baseline(now=None):
    """Palestine's share as a target in each of the four weeks before the current one (used by the assessment)."""
    now = now or datetime.now(timezone.utc)
    out = []
    for k in range(1, 5):
        end = now - timedelta(days=7 * k)
        res = cf_get("attacks/layer7/top/locations/target", limit=200,
                     dateStart=(end - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                     dateEnd=end.strftime("%Y-%m-%dT%H:%M:%SZ"))
        row = next((r for r in res["top_0"] if r.get("targetCountryAlpha2") == "PS"), None)
        if row:
            out.append(float(row["value"]))
    return out

def apply_target_share(data, share, baseline=None):
    value, rank, total = share
    data.setdefault("signals", {})["cloudflare"] = {"share": value, "baseline": baseline or []}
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
            "id": "auto-outage-" + str(a.get("id", start)), "severity": "info",
            "title": {"en": "Internet disruption in Palestine", "ar": "انقطاع أو اضطراب في الإنترنت في فلسطين"},
            "body": {"en": str(desc), "ar": str(desc)},
            "seen": start, "source": "Cloudflare Radar"})
    keep = [t for t in data.get("threats", []) if not str(t.get("id", "")).startswith("auto-outage-")]
    data["threats"] = cards + keep

# ---------- abuse.ch URLhaus ----------
URLHAUS_CACHE = os.path.join(HERE, "urlhaus_recent.csv")
URLHAUS_COLS = ["id", "dateadded", "url", "url_status", "threat", "tags", "link", "reporter"]
PS_KEYWORDS = ["palestine", "bankofpalestine", "palpay", "jawwal", "paltel", "hadara", "+970"]

def load_domain_sectors():
    """domains.json (built by build_domains.py): {"government": [...], "education": [...], "banks": [...]}.
    Returns {domain: sector}. Missing or broken file means no domain list; the .ps and keyword checks still apply."""
    try:
        d = json.load(open(os.path.join(HERE, "domains.json"), encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    out = {}
    if isinstance(d, dict):
        for sector, lst in d.items():
            if isinstance(lst, list):
                for x in lst:
                    if isinstance(x, str) and x.strip():
                        out.setdefault(x.strip().lower().lstrip("*."), sector)
    return out

PS_DOMAIN_SECTOR = load_domain_sectors()
PS_DOMAINS = set(PS_DOMAIN_SECTOR)

def sector_of_host(host):
    """Sector of the listed domain that host is, or sits under (mail.birzeit.edu -> education). None if not listed."""
    parts = host.split(".")
    for i in range(len(parts)):
        sec = PS_DOMAIN_SECTOR.get(".".join(parts[i:]))
        if sec:
            return sec
    return None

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
    return host.endswith(".ps") or any(k in u for k in PS_KEYWORDS) or sector_of_host(host) is not None

def apply_urlhaus(data, rows, today=None):
    """Counts matching URLs added in the last 7 days vs the 7 days before. Counts only; no URLs are stored."""
    today = today or datetime.now(timezone.utc).date()
    d7, d14 = str(today - timedelta(days=7)), str(today - timedelta(days=14))
    if not rows:
        raise RuntimeError("URLhaus feed was empty")
    first_day = min(r["dateadded"][:10] for r in rows)
    last = prev = 0
    for r in rows:
        if not is_palestinian_url(r["url"]):
            continue
        day = r["dateadded"][:10]
        if day >= d7: last += 1
        elif day >= d14: prev += 1
    change = round((last - prev) / prev * 100, 1) if (prev and first_day <= d14) else None   # no comparison without an earlier week to compare with
    # For the assessment only hostnames that are verifiably Palestinian count (.ps or a listed domain), each once.
    hosts = set()
    for r in rows:
        host = urlparse(r["url"].lower()).hostname or ""
        if r["dateadded"][:10] >= d7 and (host.endswith(".ps") or sector_of_host(host) is not None):
            hosts.add(host)
    data.setdefault("signals", {})["urlhaus"] = {"hosts": len(hosts)}   # the number only; no host names are stored
    upsert_metric(data, {
        "id": "links", "value": last, "change": change,
        "label": {"ar": "روابط خبيثة وصفحات تصيّد جديدة (آخر 7 أيام)",
                  "en": "New malicious and phishing links (last 7 days)"},
        "source": "abuse.ch URLhaus"})

# ---------- Shodan ----------
# history.json lives next to data.json, in the folder the website serves, so the page can fetch it.
# Older versions wrote it to collector/history.json, which the website could not reach. That file is still
# read (its entries are merged in, never deleted) but nothing writes to it any more.
HISTORY = os.path.join(os.path.dirname(DATA), "history.json")
LEGACY_HISTORY = os.path.join(HERE, "history.json")
SNAPSHOT_DAYS = 400     # snapshots are kept this long; the page shows 7, 30 or 90 days

def shodan_total():
    """Number of internet-facing hosts Shodan lists in Palestine. The count call uses no query credits."""
    q = urllib.parse.urlencode({"key": os.environ["SHODAN_API_KEY"], "query": "country:PS"})
    with urllib.request.urlopen("https://api.shodan.io/shodan/host/count?" + q, timeout=60) as r:
        total = int(json.load(r)["total"])
    if total <= 0:
        raise RuntimeError("Shodan returned a total of 0 for country:PS")
    return total

def _read_history_file(path):
    """Returns (dict, ok). A file that exists but cannot be parsed is renamed, never overwritten."""
    if not os.path.exists(path):
        return {}, True
    try:
        d = json.load(open(path, encoding="utf-8"))
        if isinstance(d, dict):
            return d, True
    except (OSError, ValueError):
        pass
    bad = path + ".corrupt-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    try:
        os.replace(path, bad)
        print("   history file could not be read; kept as", os.path.basename(bad))
    except OSError:
        pass
    return {}, False

def load_history():
    hist, _ = _read_history_file(HISTORY)
    if os.path.abspath(LEGACY_HISTORY) != os.path.abspath(HISTORY) and os.path.exists(LEGACY_HISTORY):
        try:
            old = json.load(open(LEGACY_HISTORY, encoding="utf-8"))
        except (OSError, ValueError):
            old = {}
        for key in ("exposed", "risky", "creds"):
            if isinstance(old.get(key), dict):
                dst = hist.setdefault(key, {})
                for day, v in old[key].items():
                    dst.setdefault(day, v)        # an entry already in the new file wins
    return hist

def save_history(hist):
    os.makedirs(os.path.dirname(HISTORY), exist_ok=True)
    tmp = HISTORY + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(hist, f, ensure_ascii=False, indent=1)
    os.replace(tmp, HISTORY)

def apply_shodan(data, total, today=None):
    today = today or datetime.now(timezone.utc).date()
    hist = load_history()
    series = hist.setdefault("exposed", {})
    series[str(today)] = total
    for d in sorted(series)[:-60]:      # keep the last 60 days
        del series[d]
    save_history(hist)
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
    # Automated cards are "info": a count from Shodan is not an assessment. Analysts assign severity in threats.json.
    (23, "info", ("Telnet", "Telnet"),
     ("Telnet sends passwords as plain text and is a common botnet target. Exposed does not mean compromised.",
      "تلنت يرسل كلمات المرور كنص مكشوف وهو هدف شائع للشبكات الخبيثة. المكشوف لا يعني المخترق.")),
    (3389, "info", ("Remote Desktop (RDP)", "RDP"),
     ("Exposed RDP is a common way in for ransomware. Exposed does not mean compromised.",
      "خدمة RDP المكشوفة بوابة دخول شائعة لهجمات الفدية. المكشوف لا يعني المخترق.")),
    (445, "info", ("SMB file sharing", "SMB"),
     ("SMB should not face the internet. It has been used by wormable exploits. Exposed does not mean compromised.",
      "لا يجب أن تكون خدمة SMB مكشوفة على الإنترنت، وقد استُغلت في ثغرات ذات انتشار ذاتي. المكشوف لا يعني المخترق.")),
    (21, "info", ("FTP", "FTP"),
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
    total = sum(n for _, n in counts)
    data.setdefault("signals", {})["shodan"] = {"total": total}
    hist = load_history()
    series = hist.setdefault("risky", {})
    series[today] = total
    for d in sorted(series)[:-60]:
        del series[d]
    save_history(hist)
    cards = []
    by_port = {p: (sev, name, why) for p, sev, name, why in RISKY}
    for port, n in counts:
        if n <= 0:
            continue
        sev, name, why = by_port[port]
        cards.append({
            "id": f"auto-shodan-{port}", "severity": sev,
            "title": {"en": f"{name[0]} is exposed on {n:,} hosts in Palestine, according to Shodan",
                      "ar": f"خدمة {name[1]} مكشوفة في فلسطين، العدد: {n:,} حسب Shodan"},
            "body": {"en": why[0], "ar": why[1]},
            "source": "Shodan"})
    keep = [t for t in data.get("threats", []) if not str(t.get("id", "")).startswith("auto-shodan-")]
    data["threats"] = cards + keep

# ---------- Detailed records (details.json, next to data.json) ----------
# Public file: domain names and counts only. No IP addresses, no host-to-service pairs, nothing about people.
def details_path():
    return os.path.join(os.path.dirname(DATA), "details.json")

def load_details():
    d, _ = _read_history_file(details_path())
    return d

def save_details(key, value):
    d = load_details()
    d[key] = dict(value, updated=now_utc())
    tmp = details_path() + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=1)
    os.replace(tmp, details_path())

SHODAN_PAUSE = 1.1          # Shodan allows about one request per second

def shodan_get(path, **params):
    """One paced request. Retries rate limits (429), server errors and network errors; other errors are raised."""
    q = urllib.parse.urlencode({"key": os.environ["SHODAN_API_KEY"], **params})
    for attempt in range(4):
        time.sleep(SHODAN_PAUSE)
        try:
            with urllib.request.urlopen(f"https://api.shodan.io/{path}?{q}", timeout=90) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if attempt == 3 or not (e.code == 429 or e.code >= 500):
                raise
            wait = e.headers.get("Retry-After") if e.headers else None
            time.sleep(int(wait) if str(wait).isdigit() else 2 ** (attempt + 1))
        except (urllib.error.URLError, TimeoutError, ValueError):
            if attempt == 3:
                raise
            time.sleep(2 ** (attempt + 1))

def listed_roots():
    """{main domain: sector} from domains.json only."""
    out = {}
    for dom, sec in PS_DOMAIN_SECTOR.items():
        r = registrable(dom)
        if r and r not in TWO_LEVEL:
            out.setdefault(r, sec)
    return out

def shodan_listed_counts():
    """Host count per listed domain (count call, no query credits). 0 = no results; None = request failed."""
    rows, errors = [], 0
    for dom, sec in sorted(listed_roots().items()):
        count = None
        if errors < 5:                   # stop asking after 5 failures in a row
            try:
                count = int(shodan_get("shodan/host/count", query="hostname:" + dom)["total"])
                errors = 0
            except Exception:
                errors += 1
        rows.append({"name": dom, "sector": sec, "count": count})
    return rows

def shodan_details():
    """Runs the facet call and records whether it failed, returned nothing or worked."""
    try:
        total = _shodan_details()
    except Exception as e:           # only the HTTP code or error type: never the URL, which holds the key
        save_details("shodan_status", {"state": "failed", "error": str(getattr(e, "code", type(e).__name__))})
        raise
    save_details("shodan_status", {"state": "ok" if total else "empty"})

def _shodan_details():
    """Summary counts from the count call (facets). Each list is separate, so no service is tied to a host."""
    q = urllib.parse.urlencode({"key": os.environ["SHODAN_API_KEY"], "query": "country:PS",
                                "facets": "domain:200,port:30,org:30,city:30,product:30"})
    with urllib.request.urlopen("https://api.shodan.io/shodan/host/count?" + q, timeout=60) as r:
        body = json.load(r)
    facets = body["facets"]
    out = {"total": int(body["total"])}
    for name in ("domain", "port", "org", "city", "product"):
        out[name] = [{"name": str(x["value"]), "count": int(x["count"])} for x in facets.get(name, [])]
    for x in out["domain"]:
        x["sector"] = sector_of_host(x["name"])
    out["listed"] = shodan_listed_counts()
    if out["domain"] or out["listed"]:
        save_details("shodan", out)
        return out["total"]
    return 0

# ---------- History snapshots ----------
# One snapshot per indicator per day (the UTC date of the collection). It is written only when the source that
# fills the indicator succeeded in this run. If a source fails, nothing is written for it: no zero, no copy of the
# old value. When a source succeeds more than once in a day, the latest success replaces that day's snapshot.
# Snapshot fields: value, source, taken (when it was saved, UTC), source_updated (the source's own last successful
# update, UTC), state ("fresh" for a new collection, "migrated" for entries moved from the older series, whose
# collection time was not recorded). The creds snapshot also keeps the number of domains checked and the
# per-sector split. Nothing is created for days before collection started.
SNAPSHOT_OF = {"cloudflare": ["attack_trend"], "cloudflare_target": ["attacks"], "abusech": ["links"],
               "shodan": ["exposed"], "hudsonrock": ["creds"]}

def record_snapshots(data, ok_at, failed_at=None):
    """ok_at / failed_at: {source name: timestamp} for the sources that succeeded / failed in this run.
    A failure is logged under "failures" (no value) only for a day that has no successful snapshot."""
    hist = load_history()
    # Daily Shodan totals that an earlier version stored under series.exposed. The original is left in place.
    for day, v in (hist.get("series", {}).get("exposed") or {}).items():
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            hist.setdefault("exposed", {}).setdefault(day, v)
    snaps = hist.setdefault("snapshots", {})
    by_id = {m["id"]: m for m in data["metrics"]}
    for source, ts in ok_at.items():
        for ind in SNAPSHOT_OF.get(source, []):
            m = by_id.get(ind)
            if not m or m.get("value") is None or isinstance(m["value"], bool):
                continue                       # a missing figure is never stored as 0
            day = ts[:10]
            value = m["value"]
            if ind == "attacks":               # the card shows the share rounded to 3 decimals; keep Cloudflare's own figure in the history
                raw = data.get("signals", {}).get("cloudflare", {}).get("share")
                if isinstance(raw, (int, float)) and not isinstance(raw, bool):
                    value = raw
            snap = {"value": value, "source": m.get("source"), "taken": ts,
                    "source_updated": data.get("sources_updated", {}).get(source, ts), "state": "fresh"}
            if ind == "creds":
                pair = hist.get("creds", {}).get(day)
                if isinstance(pair, list) and len(pair) == 2:
                    snap["domains"] = pair[1]
                snap["by_sector"] = [{"label": i["label"], "value": i["value"]} for i in data.get("sectors", {}).get("items", [])]
            snaps.setdefault(ind, {})[day] = snap
    # entries from the older series become snapshots too (once; existing snapshots are never replaced)
    for day, v in hist.get("exposed", {}).items():
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            snaps.setdefault("exposed", {}).setdefault(day, {"value": v, "source": "Shodan", "taken": None,
                                                              "source_updated": None, "state": "migrated"})
    for day, pair in hist.get("creds", {}).items():
        if isinstance(pair, list) and len(pair) == 2 and isinstance(pair[0], (int, float)):
            snaps.setdefault("creds", {}).setdefault(day, {"value": pair[0], "domains": pair[1], "source": "Hudson Rock",
                                                           "taken": None, "source_updated": None, "state": "migrated"})
    fails = hist.setdefault("failures", {})
    for source, ts in (failed_at or {}).items():
        for ind in SNAPSHOT_OF.get(source, []):
            if ts[:10] not in snaps.get(ind, {}):
                fails.setdefault(ind, {})[ts[:10]] = ts
    for ind in fails:
        fails[ind] = {d: t for d, t in sorted(fails[ind].items())[-SNAPSHOT_DAYS:] if d not in snaps.get(ind, {})}
    for ind in list(snaps):
        series = dict(sorted(snaps[ind].items()))            # oldest first, easy to read and to diff
        snaps[ind] = {d: series[d] for d in sorted(series)[-SNAPSHOT_DAYS:]}
    hist["version"] = 2
    hist["note"] = ("snapshots: one per indicator per day (UTC date of collection), written only after the source "
                    "succeeded. The keys exposed, risky and creds are the older series, kept as they were.")
    save_history(hist)

# ---------- Hudson Rock: accounts found in infostealer logs, by sector ----------
# Uses the free lookup https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain=...  (no API key).
# Per domain it returns "employees" and "users" counts. Only those two numbers are read and added up; nothing else is stored.
# "totalStealers" in the same answer is Hudson Rock's WORLDWIDE total, so it is never used.
# The free lookup has no verified per-domain count of infected computers, so that figure stays empty.
HR_URL = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?"
HR_PAUSE = 0.4            # seconds between requests (the limit is 50 per 10 seconds)
HR_MAX_MISSING = 0.05     # more than 5% of domains failing means the total would be too low to publish
HR_REFRESH_HOURS = 20     # the list is large, so this source runs about once a day
TWO_LEVEL = {"gov.ps", "sec.ps", "plo.ps", "edu.ps", "com.ps", "org.ps", "net.ps"}
SECTOR_LABELS = {"government": ("الحكومة", "Government"), "education": ("التعليم", "Education"),
                 "banks": ("البنوك والدفع الإلكتروني", "Banks and e-payment")}

def registrable(domain):
    """mail.birzeit.edu -> birzeit.edu, www.mofa.gov.ps -> mofa.gov.ps. Sub-domains are counted under their main domain, once."""
    parts = domain.lower().strip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else None

def hudsonrock_roots():
    """{main domain: sector} from domains.json, plus domains_seed.json if domains.json has not been built yet."""
    pairs = dict(PS_DOMAIN_SECTOR)
    try:
        seed = json.load(open(os.path.join(HERE, "domains_seed.json"), encoding="utf-8"))
        for sec, lst in seed.items():
            for x in lst if isinstance(lst, list) else []:
                pairs.setdefault(str(x).strip().lower().lstrip("*."), sec)
    except (OSError, ValueError):
        pass
    roots = {}
    for dom, sec in pairs.items():
        r = registrable(dom)
        if r and r not in TWO_LEVEL:
            roots.setdefault(r, sec)
    return roots

def hudsonrock_lookup(domain):
    """(employees, users) for one domain. Anything else in the answer is ignored."""
    last = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(HR_URL + urllib.parse.urlencode({"domain": domain}),
                                         headers={"User-Agent": "zaytoun-radar/0.1"})
            with urllib.request.urlopen(req, timeout=60) as r:
                body = json.load(r)
            e, u = body["employees"], body["users"]
            if isinstance(e, bool) or isinstance(u, bool) or not isinstance(e, int) or not isinstance(u, int) or e < 0 or u < 0:
                raise ValueError("unexpected answer")
            return e, u
        except urllib.error.HTTPError as ex:
            last = ex
            time.sleep(10 if ex.code == 429 else 2 * (attempt + 1))
        except Exception as ex:
            last = ex
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"{domain}: {last}")

def hudsonrock_collect():
    roots = hudsonrock_roots()
    if not roots:
        raise Skip("no domain list: run build_domains.py or fill domains_seed.json")
    per_sector, ok, missing, rows = {}, 0, [], []
    for n, (dom, sec) in enumerate(sorted(roots.items())):
        if n:
            time.sleep(HR_PAUSE)
        try:
            e, u = hudsonrock_lookup(dom)
            per_sector[sec] = per_sector.get(sec, 0) + e + u
            ok += 1
            rows.append({"domain": dom, "sector": sec, "employees": e, "users": u})
        except Exception:
            missing.append(dom)
            rows.append({"domain": dom, "sector": sec, "employees": None, "users": None})
        if n and n % 25 == 0:
            print(f"   Hudson Rock: {n}/{len(roots)} domains")
    if len(missing) > HR_MAX_MISSING * len(roots):
        raise RuntimeError(f"Hudson Rock failed for {len(missing)} of {len(roots)} domains")
    save_details("hudsonrock", {"domains": rows})
    return per_sector, ok, len(roots)

def apply_hudsonrock(data):
    last = data.get("sources_updated", {}).get("hudsonrock")
    if last and load_details().get("hudsonrock"):      # collect at once if the per-domain list is missing
        age = datetime.now(timezone.utc) - datetime.fromisoformat(last)
        if age < timedelta(hours=HR_REFRESH_HOURS):
            raise Skip("refreshed less than %d hours ago" % HR_REFRESH_HOURS)
    per_sector, ok, total_domains = hudsonrock_collect()
    total = sum(per_sector.values())
    today = datetime.now(timezone.utc).date()
    hist = load_history()
    series = hist.setdefault("creds", {})
    series[str(today)] = [total, ok]
    for d in sorted(series)[:-60]:
        del series[d]
    save_history(hist)
    change = None                       # only against a day-7 value computed from the same number of domains
    for back in (7, 6, 8, 5, 9):
        old = series.get(str(today - timedelta(days=back)))
        if old and old[1] == ok and old[0] > 0:
            change = round((total - old[0]) / old[0] * 100, 1)
            break
    upsert_metric(data, {
        "id": "creds", "value": total, "change": change, "origin": "zr-hudsonrock",
        "label": {"ar": f"حسابات موظفين ومستخدمين ظهرت في سجلات برمجيات سرقة البيانات، للنطاقات المدرجة فقط ({ok} نطاقًا)",
                  "en": f"Employee and customer accounts found in infostealer logs, listed domains only ({ok} domains)"},
        "source": "Hudson Rock"})
    items = [{"label": {"ar": SECTOR_LABELS.get(k, (k, k))[0], "en": SECTOR_LABELS.get(k, (k, k))[1]}, "value": v}
             for k, v in sorted(per_sector.items(), key=lambda kv: -kv[1])]
    data["sectors"] = {
        "source": "Hudson Rock", "origin": "zr-hudsonrock", "items": items,
        "label": {"ar": "حسابات الموظفين والمستخدمين المسرّبة حسب القطاع", "en": "Employee and customer accounts found in infostealer logs, by sector"},
        "note": {"ar": f"الأرقام تخص {ok} نطاقًا مدرجًا فقط، وليست كل المؤسسات الفلسطينية.",
                 "en": f"Counts cover only the {ok} listed domains, not every Palestinian organisation."}}

# ---------- Threat level: automatic assessment, with an optional analyst override ----------
def apply_threat_level(data):
    """data["assessment"] is always the automatic result (see assessment.py).
    An analyst can override the displayed level with threat_level.json next to this file:
      {"level": "guarded", "basis": {"ar": "...", "en": "..."}}      level: low | guarded | high | critical
    Delete the file to go back to the automatic level."""
    auto = assessment.assess(data, load_history())
    data["assessment"] = auto
    data["threat_level"], data["threat_basis"] = auto["level"], None
    data["threat_source"] = "auto" if auto["level"] else None
    try:
        t = json.load(open(os.path.join(HERE, "threat_level.json"), encoding="utf-8"))
        if t.get("level") in ("low", "guarded", "high", "critical"):
            data["threat_level"], data["threat_basis"], data["threat_source"] = t["level"], t.get("basis"), "manual"
    except (OSError, ValueError):
        pass

# ---------- Items written by an analyst (Palestine-specific) ----------
def manual_file(name):
    return os.path.exists(os.path.join(HERE, name))

def load_manual(name):
    """advisories.json / threats.json next to collector.py: a list of entries. Missing file means no entries."""
    try:
        items = json.load(open(os.path.join(HERE, name), encoding="utf-8"))
        return items if isinstance(items, list) else []
    except (OSError, ValueError):
        return []

def apply_manual(data):
    """advisories.json and threats.json win when they exist. Without them, entries an analyst typed into data.json are kept.
    Advisory keys: date, severity (low|medium|high|critical), title, sector, action ({"ar","en"} for title, sector and action)."""
    is_auto = lambda x: str(x.get("id", "")).startswith("auto-")
    adv = load_manual("advisories.json") if manual_file("advisories.json") else [a for a in data.get("advisories", []) if not is_auto(a)]
    for a in adv:
        if "sector" not in a and "audience" in a:
            a["sector"] = a["audience"]
    data["advisories"] = sorted(adv, key=lambda a: a.get("date", ""), reverse=True)
    auto = [t for t in data.get("threats", []) if is_auto(t)]
    own = load_manual("threats.json") if manual_file("threats.json") else [t for t in data.get("threats", []) if not is_auto(t)]
    data["threats"] = auto + own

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
        _m("attack_trend", "متوسط نشاط الهجمات الصادرة من الشبكات الفلسطينية، آخر 7 أيام (قيمة نسبية من Cloudflare، 1 = أعلى يوم في 30 يومًا)", "Average attack activity from Palestinian networks, last 7 days (Cloudflare relative value, 1 = busiest day in 30 days)", "Cloudflare Radar"),
        _m("attacks", "نسبة الهجمات العالمية التي استهدفت مواقع مسجّلة في فلسطين على Cloudflare خلال آخر 7 أيام", "Palestine's share of worldwide web attacks on Cloudflare sites, 7 days", "Cloudflare Radar"),
    ],
    "trend": {"label": {"ar": "", "en": ""}, "source": "Cloudflare Radar", "points": []},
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
        items = [data["trend"]] + [m for m in data["metrics"] if m["id"] == "attack_trend"]
    elif name == "shodan_exposure":
        items = [t for t in data["threats"] if str(t.get("id", "")).startswith("auto-shodan-")]
    elif name == "cloudflare_outages":
        items = [t for t in data["threats"] if str(t.get("id", "")).startswith("auto-outage-")]
    elif name == "hudsonrock":
        items = [m for m in data["metrics"] if m["id"] == "creds"] + [data["sectors"]]
    else:
        items = []
    for it in items:
        if ok:
            it["updated"], it["stale"] = ts, False
        else:
            it["stale"] = True
    if ok:
        data.setdefault("sources_updated", {})[name] = ts

KNOWN_SOURCES = {"cloudflare", "cloudflare_target", "cloudflare_outages", "abusech", "shodan", "shodan_exposure", "shodan_details", "hudsonrock"}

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
    d["live"] = [k for k in d.get("live", []) if k in KNOWN_SOURCES]
    # Hudson Rock figures are kept only if this collector's own Hudson Rock code wrote them (origin "zr-hudsonrock").
    # Anything else found in data.json came from elsewhere and is cleared rather than shown unverified.
    defaults = {m["id"]: m for m in DEFAULT_DATA["metrics"]}
    for i, m in enumerate(d["metrics"]):
        if m["id"] in ("stealer", "creds") and m.get("origin") != "zr-hudsonrock":
            d["metrics"][i] = json.loads(json.dumps(defaults[m["id"]]))
    if (d.get("sectors") or {}).get("origin") != "zr-hudsonrock":
        d["sectors"] = json.loads(json.dumps(DEFAULT_DATA["sectors"]))
    d["advisories"] = [a for a in d.get("advisories", []) if not str(a.get("id", "")).startswith("auto-kev-")]
    # a trend saved by an older version (hourly points) is dropped, so a 7-day hourly chart is never shown as the 30-day one
    if any(len(str(pt.get("date", ""))) != 10 for pt in d["trend"].get("points", [])):
        d["trend"] = json.loads(json.dumps(DEFAULT_DATA["trend"]))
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
    ok_at, failed_at = {}, {}
    for name, run in (("cloudflare", lambda: apply_cloudflare(data, cloudflare_daily(), _safe(cloudflare_origin_rank))),
                      ("cloudflare_target", lambda: apply_target_share(data, cloudflare_target_share(), _safe(cloudflare_target_baseline))),
                      ("cloudflare_outages", lambda: apply_outages(data, cloudflare_outages())),
                      ("abusech", lambda: apply_urlhaus(data, urlhaus_rows())),
                      ("shodan", lambda: apply_shodan(data, shodan_total())),
                      ("shodan_details", shodan_details),
                      ("shodan_exposure", lambda: apply_shodan_risky(data, shodan_risky())),
                      ("hudsonrock", lambda: apply_hudsonrock(data))):
        try:
            run()
            ts = now_utc()                      # collection time of this source
            mark_source(data, name, True, ts)
            ok_at[name] = ts
            succeeded += 1
            live.add(name)
            print(name + ": OK")
        except Skip as e:
            print(name + ": skipped -", e)
        except Exception as e:  # keep the previous values and their old dates, mark stale, carry on
            mark_source(data, name, False, None)
            stale.add(name)
            failed_at[name] = now_utc()
            print(name + ": FAILED, keeping previous values:", e)
    if ok_at or failed_at:
        try:
            record_snapshots(data, ok_at, failed_at)
        except Exception as e:           # history must never block publishing the current figures
            print("history: snapshots NOT saved:", e)
            stale.add("history")
    apply_manual(data)
    data["metrics"].sort(key=lambda m: ORDER.get(m["id"], 99))
    data["live"], data["stale"] = sorted(live), sorted(stale)
    apply_threat_level(data)        # after "stale" is set, so a source that failed in this run is not scored
    if succeeded:                                   # "updated" moves only when something was really refreshed
        data["updated"] = max(data["sources_updated"].values())
    os.makedirs(os.path.dirname(DATA), exist_ok=True)
    tmp = DATA + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.replace(tmp, DATA)
    print("Wrote", os.path.normpath(DATA))
    if stale:
        print("Sources that failed this run:", ", ".join(sorted(stale)))
    return 0 if succeeded else 1       # one failed source must not block publishing the others

if __name__ == "__main__":
    sys.exit(main())
