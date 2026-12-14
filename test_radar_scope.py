"""Finds out what Cloudflare Radar's location=PS means for attacks: from Palestine, or against Palestine.
Run:  py test_radar_scope.py > scope_out.txt     (then send me scope_out.txt, it holds no keys)
Needs CF_RADAR_TOKEN in .env (same folder).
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

def get(path, **params):
    q = urllib.parse.urlencode({"format": "json", **params})
    req = urllib.request.Request(f"https://api.cloudflare.com/client/v4/radar/{path}?{q}",
                                 headers={"Authorization": "Bearer " + os.environ["CF_RADAR_TOKEN"]})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r).get("result")
    except urllib.error.HTTPError as e:
        return f"HTTP {e.code}: " + e.read().decode("utf-8", "replace")[:250]
    except Exception as e:
        return f"ERROR {e}"

def vals(res):
    try:
        s = next(v for v in res.values() if isinstance(v, dict) and "timestamps" in v)
        return [round(float(x), 3) for x in next(v for k, v in s.items() if k != "timestamps")][-6:]
    except Exception:
        return str(res)[:250]

load_env()
base = dict(dateRange="7d", aggInterval="1d")
print("A. Layer 7 with a direction filter (if ignored, it equals location=PS alone).")
print("   location=PS              :", vals(get("attacks/layer7/timeseries", **base, location="PS")))
for d in ("ORIGIN", "TARGET"):
    print(f"   location=PS direction={d:6}:", vals(get("attacks/layer7/timeseries", **base, location="PS", direction=d)))

def find_ps(res):
    rows = res.get("top_0", []) if isinstance(res, dict) else []
    hit = [r for r in rows if "PS" in r.values() or "Palestine" in r.values()
           or any(isinstance(v, str) and "Palestin" in v for v in r.values())]
    return len(rows), hit, (rows[0] if rows else None)

print("\nB. Where is Palestine in the global rankings, last 7 days?")
for layer in ("layer7", "layer3"):
    for kind in ("origin", "target"):
        res = get(f"attacks/{layer}/top/locations/{kind}", dateRange="7d", limit=200)
        if isinstance(res, dict):
            n, hit, first = find_ps(res)
            print(f"   {layer} {kind}: {n} countries; Palestine:", hit if hit else "not listed")
            print("      first row:", first)
        else:
            print(f"   {layer} {kind}:", res)
