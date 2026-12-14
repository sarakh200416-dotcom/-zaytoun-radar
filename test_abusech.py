"""Checks the abuse.ch Auth-Key by downloading the URLhaus recent-URLs export.
Run:  py test_abusech.py
Needs ABUSECH_AUTH_KEY in .env (same folder). The key is never printed.
The download is saved to urlhaus_recent.csv and reused for 1 hour (fair use).
"""
import csv, io, os, sys, time, urllib.request, urllib.error
try:  # use the Windows certificate store
    import truststore
    truststore.inject_into_ssl()
except ImportError:
    pass
from urllib.parse import urlparse

CACHE = "urlhaus_recent.csv"
COLS = ["id", "dateadded", "url", "url_status", "threat", "tags", "link", "reporter"]

def load_env(path=".env"):
    if not os.path.exists(path):
        sys.exit("No .env file in this folder")
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ[k.strip()] = v.strip().strip('"').strip("'")

def download():
    key = os.environ.get("ABUSECH_AUTH_KEY", "")
    if not key:
        sys.exit("ABUSECH_AUTH_KEY is empty in .env")
    url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
    try:
        req = urllib.request.Request(url, headers={"Auth-Key": key, "User-Agent": "zaytoun-radar/0.1"})
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        sys.exit(f"HTTP {e.code} from abuse.ch (401/403: check the key; 429: rate-limited, wait)")

load_env()
if os.path.exists(CACHE) and time.time() - os.path.getmtime(CACHE) < 3600:
    text = open(CACHE, encoding="utf-8").read()
    print("Using saved file (less than 1 hour old)")
else:
    text = download()
    open(CACHE, "w", encoding="utf-8").write(text)
    print("Downloaded from abuse.ch")

lines = [l for l in text.splitlines() if l.strip() and not l.startswith("#")]
rows = [dict(zip(COLS, r)) for r in csv.reader(io.StringIO("\n".join(lines)))]
print("URLs in file:", len(rows))

KEYWORDS = ["palestine", "bankofpalestine", "palpay", "jawwal", "paltel", "hadara", "+970"]
def reason(r):
    u = r["url"].lower()
    host = urlparse(u).hostname or ""
    if host.endswith(".ps"): return "host .ps"
    for k in KEYWORDS:
        if k in u: return "keyword " + k
    if "PSE" in r["tags"].upper().split(","): return "tag PSE"
    return None

hits = [(r, reason(r)) for r in rows if reason(r)]
print("Palestine-matching URLs:", len(hits))
for r, why in hits[:10]:
    print(f"  [{why}] {r['url'][:90]} | {r['threat']} | {r['url_status']}")
