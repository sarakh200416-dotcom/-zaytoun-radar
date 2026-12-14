"""Tries several free Cloudflare Radar endpoints for Palestine and prints what each returns.
Run:  py test_radar_more.py > radar_out.txt     (then send me radar_out.txt, it holds no keys)
Needs CF_RADAR_TOKEN in .env (same folder). The token is never printed.
"""
import json, os, sys, urllib.request, urllib.error, urllib.parse
try:
    import truststore
    truststore.inject_into_ssl()
except ImportError:
    pass

def load_env(path=".env"):
    if not os.path.exists(path):
        sys.exit("No .env file in this folder")
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ[k.strip()] = v.strip().strip('"').strip("'")

load_env()
TESTS = [
    ("Layer 7 attack targets by industry", "attacks/layer7/top/industry", {"location": "PS", "dateRange": "7d"}),
    ("Layer 7 attack targets by vertical", "attacks/layer7/top/vertical", {"location": "PS", "dateRange": "7d"}),
    ("Layer 3 attacks, daily", "attacks/layer3/timeseries", {"location": "PS", "dateRange": "7d", "aggInterval": "1d"}),
    ("Layer 7 attacks, hourly, last day", "attacks/layer7/timeseries", {"location": "PS", "dateRange": "1d", "aggInterval": "1h"}),
    ("Outages", "annotations/outages", {"location": "PS", "dateRange": "30d", "limit": 5}),
]
for title, path, params in TESTS:
    print("=" * 70)
    print(title, "|", path, params)
    q = urllib.parse.urlencode({"format": "json", **params})
    req = urllib.request.Request(f"https://api.cloudflare.com/client/v4/radar/{path}?{q}",
                                 headers={"Authorization": "Bearer " + os.environ["CF_RADAR_TOKEN"]})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            body = json.load(r)
        print("success:", body.get("success"), body.get("errors", ""))
        print(json.dumps(body.get("result"), ensure_ascii=False)[:900])
    except urllib.error.HTTPError as e:
        print("HTTP", e.code, e.read().decode("utf-8", "replace")[:300])
    except Exception as e:
        print("ERROR", e)
