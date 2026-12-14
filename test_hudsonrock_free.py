"""Tries Hudson Rock's free OSINT lookup, which is documented without an API key. Run once:  py test_hudsonrock_free.py [domain]
It prints field NAMES and numbers only (list sizes, numeric values). It never prints text values, so no names,
emails or passwords appear on screen."""
import json, sys, urllib.request, urllib.error, urllib.parse
try:
    import truststore
    truststore.inject_into_ssl()
except ImportError:
    pass

domain = sys.argv[1] if len(sys.argv) > 1 else "birzeit.edu"
url = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?" + urllib.parse.urlencode({"domain": domain})
req = urllib.request.Request(url, headers={"User-Agent": "zaytoun-radar/0.1"})
try:
    with urllib.request.urlopen(req, timeout=60) as r:
        body = json.load(r)
        print("HTTP", r.status, "| domain:", domain)
except urllib.error.HTTPError as e:
    print("HTTP", e.code, {401: "needs a key", 403: "blocked", 404: "not found", 429: "rate limit"}.get(e.code, "error"))
    sys.exit(1)

def describe(x, path="", depth=0):
    if isinstance(x, dict):
        for k, v in x.items():
            describe(v, f"{path}.{k}" if path else k, depth + 1)
    elif isinstance(x, list):
        print(f"  {path}: list of {len(x)}")
    elif isinstance(x, (int, float)) and not isinstance(x, bool):
        print(f"  {path}: {x}")
    else:
        print(f"  {path}: ({type(x).__name__})")
describe(body)
