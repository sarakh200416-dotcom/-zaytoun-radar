"""Checks that the Cloudflare Radar token in .env works.
Run:  py test_cloudflare.py
Needs a file named .env in the same folder containing:  CF_RADAR_TOKEN=your_token
"""
import json, os, sys, urllib.request, urllib.error, urllib.parse

def load_env(path=".env"):
    if not os.path.exists(path):
        sys.exit("No .env file found in this folder. Create it with a line: CF_RADAR_TOKEN=your_token")
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ[k.strip()] = v.strip().strip('"').strip("'")

def get(path, **params):
    q = urllib.parse.urlencode({"format": "json", **params})
    req = urllib.request.Request(
        f"https://api.cloudflare.com/client/v4/radar/{path}?{q}",
        headers={"Authorization": "Bearer " + os.environ["CF_RADAR_TOKEN"]})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit(f"HTTP {e.code} on {path}: {e.read().decode('utf-8','replace')[:300]}")

load_env()
if not os.environ.get("CF_RADAR_TOKEN"):
    sys.exit("CF_RADAR_TOKEN is empty in .env")

r = get("http/summary/device_type", dateRange="7d")
print("1. Token test (global device types):", "OK" if r.get("success") else "FAILED", r.get("errors", ""))

r = get("attacks/layer7/timeseries", location="PS", dateRange="30d", aggInterval="1d")
print("2. Palestine layer 7 attacks, 30 days:", "OK" if r.get("success") else "FAILED", r.get("errors", ""))
res = r.get("result", {})
for name, series in res.items():
    if isinstance(series, dict) and "timestamps" in series:
        vals = next((v for k, v in series.items() if k != "timestamps"), [])
        print(f"   {name}: {len(series['timestamps'])} days, last values {vals[-5:]}")
