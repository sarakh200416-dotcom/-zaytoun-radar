"""Offline tests: no network, no keys. Run:  python test_collector.py
They use mocked source responses, so they test OUR logic (matching, stale handling, scoring, history, privacy),
not whether the live APIs still return the shapes assumed here."""
import json, os, tempfile, urllib.error
from datetime import datetime, timedelta, timezone
import collector as c

NOW = datetime(2026, 12, 13, 12, 0, tzinfo=timezone.utc)
FAIL = []
def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond: FAIL.append(name)

def setup(domains):
    tmp = tempfile.mkdtemp()
    c.HERE = tmp; c.DATA = tmp + "/data.json"; c.HISTORY = tmp + "/history.json"
    c.DOMAINS_FILE = tmp + "/domains.json"
    json.dump(domains, open(c.DOMAINS_FILE, "w"))
    return tmp

def entry(dom, status="verified"):
    return {"name": {"en": dom}, "domain": dom, "status": status}

DOMS = {"universities_and_education": [entry("example.edu"), entry("mail.example.edu"), entry("dup.edu"), entry("dup.edu"), entry("unver.edu", "unverified")],
        "banks_and_payment": [entry("bank.ps"), entry("https://www.WWW-bad_domain")], "government": []}
setup(DOMS)
idx = c.load_domains()

# ---- 1. domain loading and matching
check("only verified loaded", set(idx) == {"example.edu", "dup.edu", "bank.ps"})
check("unverified excluded", "unver.edu" not in idx)
check("subdomain entry dropped (parent listed)", "mail.example.edu" not in idx)
check("exact match", c.match_host("example.edu", idx)["sector"] == "universities_and_education")
check("subdomain match", c.match_host("a.b.example.edu", idx) is not None)
check("look-alike does NOT match", c.match_host("notexample.edu", idx) is None and c.match_host("example.edu.evil.com", idx) is None)
check("bare TLD never matches", c.match_host("ps", idx) is None and c.match_host("edu", idx) is None)
check("ip host no match", c.match_host("10.0.0.1", idx) is None)
check("none host no match", c.match_host(None, idx) is None)

# ---- helpers
def fresh_ctx(index=idx):
    return c.Ctx(c.load_data(), c.load_history(), index, NOW)

# ---- 2. URLhaus: only verified domains, window, dedupe, no URL stored
rows = [["1", "2026-12-12 10:00:00", "http://x.example.edu/a.exe"], ["1", "2026-12-12 10:00:00", "http://x.example.edu/a.exe"],
        ["2", "2026-12-10 10:00:00", "http://bank.ps/p"], ["3", "2026-12-01 10:00:00", "http://example.edu/old"],
        ["4", "2026-12-12 10:00:00", "http://random.ps/p"], ["5", "2026-12-12 10:00:00", "http://palestine-news.com/p"],
        ["6", "2026-12-04 10:00:00", "http://example.edu/prev"]]
ctx = fresh_ctx(); c.apply_urlhaus(ctx, rows)
m = c.get_metric(ctx.data, "links")
check("urlhaus counts verified only, deduped, 7d window", m["value"] == 2)
check("urlhaus previous window used for change", m["change"] is None or isinstance(m["change"], float))
check("urlhaus stores no URL", "example.edu/a.exe" not in json.dumps(ctx.data))

# ---- 3. unavailable (no verified domains) is not zero
ctx = fresh_ctx(index={})
live, stale, unav = c.run_all(ctx, [("abusech", lambda: (c.need_domains(ctx.index), c.apply_urlhaus(ctx, rows)))])
check("no domains -> not_configured, not zero", unav == {"abusech"} and c.get_metric(ctx.data, "links")["value"] is None)

# ---- 4. stale handling keeps value and old timestamp
ctx = fresh_ctx(); ctx.data["metrics"][3].update(value=1000, updated="2026-12-12T00:00:00+00:00", stale=False)
def boom(): raise urllib.error.HTTPError("u", 429, "x", {}, None)
live, stale, unav = c.run_all(ctx, [("shodan", boom)])
ex = c.get_metric(ctx.data, "exposed")
check("failed source keeps value", ex["value"] == 1000)
check("failed source marked stale + keeps old time", ex["stale"] is True and ex["updated"] == "2026-12-12T00:00:00+00:00")
check("failure error is secret-free", ctx.data["source_status"]["shodan"]["error"] == "HTTP 429")
check("failure does not stop others", "shodan" in stale)

# ---- 5. Hudson Rock sector aggregation (mock) + unavailable sector is None not 0
ctx = fresh_ctx()
fake = {"example.edu": {"employees": 10}, "dup.edu": {"employees": 5}, "bank.ps": {"employees": 0}}
c.apply_hudson(ctx, fake)
it = {i["id"]: i for i in ctx.data["sectors"]["items"]}
check("sector sum", it["universities_and_education"]["value"] == 15)
check("genuine zero shown as 0", it["banks_and_payment"]["value"] == 0)
check("sector without verified domains is None (unavailable)", it["government"]["value"] is None)
check("creds total; infected-computer metric stays unavailable (not a made-up number)", c.get_metric(ctx.data, "creds")["value"] == 15 and c.get_metric(ctx.data, "stealer")["value"] is None)
try:
    c.collect_hudson(idx, fetch=lambda d: (_ for _ in ()).throw(ValueError("x")), pause=0); ok = False
except ValueError: ok = True
check("one domain failing fails the whole source (no partial totals)", ok)

# ---- 6. ThreatFox: only verified hosts, no IOC values published
ctx = fresh_ctx()
iocs = [{"id": "1", "ioc": "bad.example.edu", "ioc_type": "domain", "malware_printable": "Foo", "threat_type": "botnet_cc", "first_seen": "2026-12-11 01:00:00 UTC"},
        {"id": "2", "ioc": "http://bank.ps/x.php", "ioc_type": "url", "malware_printable": "Foo", "first_seen": "2026-12-12 01:00:00 UTC"},
        {"id": "2", "ioc": "http://bank.ps/x.php", "ioc_type": "url", "malware_printable": "Foo", "first_seen": "2026-12-12 01:00:00 UTC"},
        {"id": "3", "ioc": "1.2.3.4:80", "ioc_type": "ip:port", "malware_printable": "Bar"},
        {"id": "4", "ioc": "evil.com", "ioc_type": "domain", "malware_printable": "Baz"}]
c.apply_threatfox(ctx, iocs)
camps = ctx.data["campaigns"]
check("threatfox groups verified only", len(camps) == 1 and camps[0]["indicators"] == 2)
check("threatfox publishes no IOC/domain", "bank.ps" not in json.dumps(camps) and "example.edu" not in json.dumps(camps))

# ---- 7. advisories: product must match; dedupe; general wording
ctx = fresh_ctx()
kev = [{"cveID": "CVE-2026-1", "vendorProject": "Acme", "product": "Router OS", "dateAdded": "2026-12-01", "requiredAction": "Patch."},
       {"cveID": "CVE-2026-2", "vendorProject": "Other", "product": "Nothing", "dateAdded": "2026-12-01", "requiredAction": "x"},
       {"cveID": "CVE-2019-3", "vendorProject": "Acme", "product": "Router OS", "dateAdded": "2019-01-01", "requiredAction": "x"}]
prods = {c.norm_name("Router OS"): ("Router OS", 40)}
c.apply_advisories(ctx, kev, prods); c.apply_advisories(ctx, kev, prods)
adv = ctx.data["advisories"]
check("advisory: matched, recent only, no duplicates", [a["id"] for a in adv] == ["auto-kev-CVE-2026-1"])
check("advisory is general, not an incident", adv[0]["type"] == "advisory" and "does not show" in adv[0]["audience"]["en"])

# ---- 8. threat level
ctx = fresh_ctx(); d = ctx.data
for mid, v in (("attacks", 0.4), ("links", 3), ("stealer", 20)):
    mt = c.get_metric(d, mid); mt.update(value=v, updated=NOW.isoformat(), stale=False)
c.compute_threat_level(d, NOW)
check("level computed from fresh indicators", d["threat_level"] == "high" and d["threat"]["score"] == round((3 + 1 + 2) / 9 * 100, 1))
c.get_metric(d, "links")["stale"] = True; c.get_metric(d, "stealer")["stale"] = True
c.compute_threat_level(d, NOW)
check("stale indicators excluded -> insufficient data, no level", d["threat_level"] is None and "لا توجد بيانات كافية" in d["threat_basis"]["ar"])
ctx = fresh_ctx(); d = ctx.data
c.get_metric(d, "exposed").update(value=999999, updated=NOW.isoformat(), stale=False)
c.compute_threat_level(d, NOW)
check("Shodan exposure alone gives no level", d["threat_level"] is None)
ctx = fresh_ctx(); d = ctx.data
c.get_metric(d, "attacks").update(value=0.016, updated=NOW.isoformat(), stale=False)
c.compute_threat_level(d, NOW)
check("one fresh indicator is not enough", d["threat_level"] is None)
c.get_metric(d, "links").update(value=0, updated=NOW.isoformat(), stale=False)
c.compute_threat_level(d, NOW)
check("fresh genuine zero counts as an indicator", d["threat_level"] == "low" and d["threat"]["score"] == 0.0)
old = (NOW - timedelta(hours=100)).isoformat()
c.get_metric(d, "links").update(updated=old)
c.compute_threat_level(d, NOW)
check("old timestamp = not fresh", "links" in d["threat"]["excluded"])

# ---- 9. history: 30-day points, gaps are None, no duplicate days, preserved on failure
ctx = fresh_ctx(); h = ctx.hist
s = c.hist_series(h, "cf_l7_target")
for i in (0, 1, 5): s[str(NOW.date() - timedelta(days=i))] = 0.0 if i == 1 else 0.02
pts = c.build_points(s, NOW.date())
check("30 points", len(pts) == 30 and pts[-1]["date"] == str(NOW.date()))
check("gap is None, genuine zero is 0.0", pts[-3]["value"] is None and pts[-2]["value"] == 0.0)
c.apply_target_share(ctx, (0.02, 80, 200), (0.02, 80, 200)); c.apply_target_share(ctx, (0.03, 80, 200), (0.03, 80, 200))
check("same day overwritten, not duplicated", len(c.hist_series(ctx.hist, "cf_l7_target")) == 3)
c.apply_origin(ctx, [("2026-12-12", 40.0), ("2026-12-13", 50.0)])
check("today's partial origin bucket not archived", "2026-12-13" not in c.hist_series(ctx.hist, "cf_l7_origin"))
c.hist_series(h, "x")["2020-01-01"] = 1; c.hist_prune(h, NOW.date())
check("old history pruned (>90d)", "2020-01-01" not in h["series"]["x"] and len(c.hist_series(h, "cf_l7_target")) == 3)
legacy = {"exposed": {"2026-12-06": 155000}}
json.dump(legacy, open(c.HISTORY, "w")); h2 = c.load_history()
hh = {"series": {"stealer": {"2026-12-13": 37562076}}}; json.dump(hh, open(c.HISTORY, "w")); check("old database-wide stealer history discarded", "stealer" not in c.load_history()["series"])
json.dump(legacy, open(c.HISTORY, "w")); h2 = c.load_history()
check("legacy history migrated", h2["series"]["exposed"]["2026-12-06"] == 155000 and "exposed" not in h2)

# ---- 10. L7 types scale handling
orig = c.cf_get
c.cf_get = lambda path, **p: {"summary_0": {"DDOS": "0.6", "WAF": "0.4"}} if "mitigation" in path else {"summary_0": {"A": "70", "B": "30"}}
t = c.cloudflare_l7_types()
check("L7 types: fractions and percents both normalised", t["mitigation_product"][0] == {"key": "DDOS", "percent": 60.0} and t["managed_rules"][0]["percent"] == 70.0)
c.cf_get = lambda path, **p: {"summary_0": {"A": "7", "B": "3"}}
try: c.cloudflare_l7_types(); ok = False
except RuntimeError: ok = True
check("L7 types: odd scale -> error, nothing invented", ok)
c.cf_get = orig

# ---- 11. L3: Palestine absent -> LookupError (unavailable)
c.cf_get = lambda path, **p: {"top_0": [{"targetCountryAlpha2": "US", "value": "50", "rank": 1}]}
try: c.cf_target_row(3, "1d"); ok = False
except LookupError: ok = True
check("L3 absent Palestine -> unavailable, not zero", ok)
c.cf_get = orig

# ---- 12. full run with everything failing: file valid, privacy, bilingual defaults
tmp = setup(DOMS)
ctx = c.Ctx(c.load_data(), c.load_history(), c.load_domains(), NOW)
def fail(): raise RuntimeError("down")
live, stale, unav = c.run_all(ctx, [(n, fail) for n, _ in c.runners(ctx)])
c.finalize(ctx, live, stale, unav); c.write_outputs(ctx)
j = json.load(open(c.DATA, encoding="utf-8"))
check("all-fail run writes valid data.json, no level", j["threat_level"] is None and set(j["stale"]) == {n for n, _ in c.runners(ctx)})
check("all-fail run did not touch history.json", not os.path.exists(c.HISTORY))
txt = json.dumps(j).lower()
check("no sensitive keys in public JSON", not any(k in txt for k in ('"password', '"email', '"username', 'bearer', 'api_key', 'auth-key')))
check("every metric has source + definition", all(m.get("source") and m.get("definition") for m in j["metrics"]))
check("every metric value is null (no fake zeros)", all(m["value"] is None for m in j["metrics"]))

# ---- 13. real sample data.json migrates
sample = {"sample": False, "updated": "2026-12-13T11:19:49+00:00", "threat_level": None, "metrics": [
    {"id": "links", "value": 0, "change": 0.0, "label": {"ar": "a", "en": "b"}, "source": "abuse.ch URLhaus", "stale": True},
    {"id": "exposed", "value": 163839, "change": 5.5, "label": {"ar": "a", "en": "b"}, "source": "Shodan", "stale": True}],
    "trend": {"points": [1]}, "sectors": {"source": "Hudson Rock", "items": []},
    "threats": [{"id": "auto-shodan-23", "severity": "high", "title": {"en": "Telnet is exposed on 354 hosts in Palestine", "ar": "x"}, "body": {"en": "b", "ar": "b"}, "seen": "2026-12-13", "source": "Shodan", "stale": True},
                {"id": "auto-outage-1", "severity": "medium", "title": {"en": "t", "ar": "t"}, "body": {"en": "b", "ar": "b"}, "seen": "2026-12-01", "source": "Cloudflare Radar"}],
    "advisories": [], "live": ["cloudflare"], "stale": [], "sources_updated": {"cloudflare": "2026-12-13T11:19:48+00:00"}}
json.dump(sample, open(c.DATA, "w"))
d = c.load_data()
check("migration: undated zero URLhaus value cleared", c.get_metric(d, "links")["value"] is None)
check("migration: old 37M stealer value wiped", c.get_metric(c.load_data(), "stealer")["value"] is None)
check("migration: real Shodan value kept", c.get_metric(d, "exposed")["value"] == 163839)
check("migration: threats split", d["exposure_alerts"][0]["hosts"] == 354 and d["exposure_alerts"][0]["port"] == 23 and len(d["disruptions"]) == 1 and "threats" not in d)
check("migration: 5 metrics, 3 trends, 3 sectors", len(d["metrics"]) == 5 and len(d["trends"]) == 3 and len(d["sectors"]["items"]) == 3)

# ---- 14. shipped domains.json is valid and everything is unverified
shipped = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "domains.json"), encoding="utf-8"))
ents = [e for k, v in shipped.items() if not k.startswith("_") for e in v]
check("shipped domains.json: valid, none verified (needs manual verification)", ents and all(e["status"] == "unverified" for e in ents))
doms = [e["domain"] for e in ents]
check("shipped domains.json: no duplicates", len(doms) == len(set(doms)))


# ---- 15. Hudson Rock tolerance for large lists
big = {f"org{i}.edu.ps": {"domain": f"org{i}.edu.ps", "sector": "universities_and_education"} for i in range(40)}
def flaky(bad):
    def f(d):
        if d in bad: raise urllib.error.HTTPError("u", 500, "x", {}, None)
        return {"employees": 1}
    return f
r = c.collect_hudson(big, fetch=flaky({"org1.edu.ps"}), pause=0)
check("1 of 40 failing is tolerated (<=5%)", len(r) == 39)
try: c.collect_hudson(big, fetch=flaky({"org1.edu.ps", "org2.edu.ps", "org3.edu.ps"}), pause=0); ok = False
except urllib.error.HTTPError: ok = True
check("3 of 40 failing fails the source", ok)
ctx = fresh_ctx(index=big); c.apply_hudson(ctx, r)
check("partial coverage recorded (lower bound)", ctx.data["sectors"]["coverage"] == {"checked": 39, "total": 40} and c.get_metric(ctx.data, "creds")["coverage"]["checked"] == 39 and c.get_metric(ctx.data, "creds")["value"] == 39)

# ---- 16. build_domains.py
import build_domains as bd
check("org_domain groups hosts to the organisation", bd.org_domain("a.b.moh.gov.ps", "gov.ps") == "moh.gov.ps" and bd.org_domain("*.moh.gov.ps", "gov.ps") == "moh.gov.ps")
check("org_domain rejects suffix itself, other suffix, emails", bd.org_domain("gov.ps", "gov.ps") is None and bd.org_domain("x.edu.ps", "gov.ps") is None and bd.org_domain("a@x.gov.ps", "gov.ps") is None)
check("registrable()", bd.registrable("www.bank.com.ps") == "bank.com.ps" and bd.registrable("a.b.example.edu") == "example.edu")
fake = {"%.gov.ps": {"a.moh.gov.ps", "moh.gov.ps", "*.mof.gov.ps", "gov.ps"}, "%.sec.ps": {"x.sec.ps"}, "%.plo.ps": set(), "%.edu.ps": {"www.uni1.edu.ps", "mail.uni1.edu.ps"}}
dd = bd.new_file()
added, failed = bd.run_build(dd, fetch=lambda q: fake.get(q))
doms = {d: k for d, (k, e) in bd.all_domains(dd).items()}
check("build: orgs grouped into the right sectors", doms["moh.gov.ps"] == "government" and doms["x.sec.ps"] == "government" and doms["uni1.edu.ps"] == "universities_and_education" and "gov.ps" not in doms)
check("build: seeds added", "najah.edu" in doms and "bankofpalestine.com" in doms)
check("build: everything unverified", all(e["status"] == "unverified" for k, (_, e) in bd.all_domains(dd).items()))
check("build output is excluded by the collector until verified", (json.dump(dd, open(c.DOMAINS_FILE, "w")), c.load_domains())[1] == {})
check("verify promotes one entry; collector then uses it", bd.verify(dd, "moh.gov.ps", "Cabinet list", "https://x") and (json.dump(dd, open(c.DOMAINS_FILE, "w")), set(c.load_domains()))[1] == {"moh.gov.ps"})
before = json.dumps(dd, sort_keys=True)
bd.run_build(dd, fetch=lambda q: fake.get(q)); 
check("re-running build changes nothing (no duplicates, no overwrites)", json.dumps(dd, sort_keys=True) == before)
check("add refuses a domain covered by a listed parent", not bd.add_candidate(dd, "government", "sub.moh.gov.ps") and not bd.add_candidate(dd, "government", "moh.gov.ps"))
added2, failed2 = bd.run_build(bd.new_file(), fetch=lambda q: None)
check("crt.sh failure reported, seeds still added", len(failed2) == 4 and sum(added2.values()) == 5)
rel = bd.related_domains("bankofpalestine.com", fetch=lambda q: {"www.bankofpalestine.com", "bop-cards.net", "pay.bop-cards.net"})
check("related domains are other registrable domains only", rel == ["bop-cards.net"])

print("\n%d failed" % len(FAIL)); raise SystemExit(1 if FAIL else 0)
