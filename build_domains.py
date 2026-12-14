"""Builds domains.json: the Palestinian domains of each sector (guide, Phase 4).

Run:  py build_domains.py            (needs internet; crt.sh is often slow, so each query retries)
Writes domains.json next to this file:
    {"government": [...], "education": [...], "banks": [...]}
collector.py reads it to recognise Palestinian domains. Hudson Rock sector counts will use it too.

Where the names come from
  - crt.sh (certificate transparency logs): everything under gov.ps, sec.ps, plo.ps and edu.ps,
    plus the sub-domains of the domains in domains_seed.json for the sectors in EXPAND.
  - domains_seed.json: domains you add by hand (banks and e-wallets from the PMA list, ministries with other endings,
    universities on .edu). Edit that file, then run this script again.

A failed crt.sh query never shrinks a list: the new result is merged with what domains.json already holds.
To remove a domain, delete it from domains.json and from the seed file by hand.
Run it about once a month to catch new domains. Exit code 1 means at least one query failed after its retries.
"""
import json, os, re, sys, time, urllib.parse, urllib.request
try:  # use the Windows certificate store
    import truststore
    truststore.inject_into_ssl()
except ImportError:
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "domains.json")
SEED = os.path.join(HERE, "domains_seed.json")

CT_SUFFIXES = {                      # sector -> suffixes listed in full from certificate logs
    "government": ["gov.ps", "sec.ps", "plo.ps"],
    "education": ["edu.ps"],
}
EXPAND = ("banks", "education")      # sectors whose seed domains are also searched for sub-domains (online banking, mail, ...)
ATTEMPTS, TIMEOUT, WAIT = 3, 120, 30
PAUSE = 5                            # seconds between queries, to stay polite to crt.sh
NAME = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")

def fetch_crt(domain):
    """Raw crt.sh answer for %.domain, retried because the service is slow and sometimes returns an error page."""
    url = "https://crt.sh/?" + urllib.parse.urlencode({"q": "%." + domain, "output": "json"})
    last = None
    for attempt in range(1, ATTEMPTS + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "zaytoun-radar/0.1"})
            with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                return json.loads(r.read().decode("utf-8", "replace"))
        except Exception as e:                       # timeout, HTTP 502/503, HTML instead of JSON
            last = e
            if attempt < ATTEMPTS:
                print(f"   {domain}: attempt {attempt} failed ({e}); waiting {WAIT * attempt}s")
                time.sleep(WAIT * attempt)
    raise RuntimeError(f"crt.sh failed for {domain}: {last}")

def ct_domains(domain):
    """Sorted names found in certificates for domain and everything under it."""
    names = set()
    for cert in fetch_crt(domain):
        for n in str(cert.get("name_value", "")).split("\n"):
            n = n.strip().lower().lstrip("*.")
            if (n == domain or n.endswith("." + domain)) and NAME.match(n):
                names.add(n)
    return sorted(names)

def clean(lst):
    out = set()
    for x in lst if isinstance(lst, list) else []:
        x = str(x).strip().lower().lstrip("*.")
        if NAME.match(x):
            out.add(x)
    return out

def read_json(path):
    try:
        d = json.load(open(path, encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}

def build():
    seed, old = read_json(SEED), read_json(OUT)
    sectors = {k: clean(v) for k, v in old.items() if isinstance(v, list)}   # start from what is already there
    for k, v in seed.items():
        if isinstance(v, list):
            sectors.setdefault(k, set()).update(clean(v))
    queries = [(sec, suf) for sec, sufs in CT_SUFFIXES.items() for suf in sufs]
    queries += [(sec, d) for sec in EXPAND for d in sorted(clean(seed.get(sec, [])))]
    failed = []
    for n, (sec, dom) in enumerate(queries):
        if n:
            time.sleep(PAUSE)
        try:
            found = ct_domains(dom)
            sectors.setdefault(sec, set()).update(found)
            print(f"{sec}: {dom} -> {len(found)} names")
        except Exception as e:
            failed.append(dom)
            print(f"{sec}: {dom} FAILED, keeping the existing list ({e})")
    result = {k: sorted(v) for k, v in sorted(sectors.items())}
    tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=1)
    os.replace(tmp, OUT)
    for k, v in result.items():
        print(f"{k}: {len(v)} domains")
    print("Wrote", OUT)
    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(build())
