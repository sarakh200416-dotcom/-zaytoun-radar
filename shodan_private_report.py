"""PRIVATE Shodan host report for the domains in domains.json. Never upload its files.
  py shodan_private_report.py                       count every domain and estimate credits (spends none)
  py shodan_private_report.py --run                 download records, using at most 10 query credits
  py shodan_private_report.py --run --max-credits 40
  add --refresh to download domains again that are already complete
No IP addresses or ports are written."""
import argparse, csv, json, math, os, sys
import collector as c

HOME = os.path.expanduser("~")
OUT = os.path.join(HOME, "shodan_private_report.csv")
SUMMARY = os.path.join(HOME, "shodan_private_summary.csv")
DONE = os.path.join(HOME, "shodan_private_done.json")
COLS = ["domain", "sector", "hostname", "organisation", "product", "city", "last_seen"]

def safe(v):                       # stop a spreadsheet from reading a value as a formula
    v = str(v or "Unavailable")
    return "'" + v if v[0] in "=+-@" else v

def write(path, header, rows):
    with open(path + ".tmp", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)
    os.replace(path + ".tmp", path)

def add(records, dom, sector, m):
    for host in m.get("hostnames") or []:
        h = host.lower().rstrip(".")
        if h != dom and not h.endswith("." + dom):
            continue
        row = [safe(v) for v in (dom, sector, h, m.get("org"), m.get("product"),
                                 (m.get("location") or {}).get("city"), m.get("timestamp"))]
        key = (row[2], row[4])                      # one record per hostname and product: the latest
        if key not in records or row[6] > records[key][6]:
            records[key] = row

def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", action="store_true")
    ap.add_argument("--refresh", action="store_true")
    ap.add_argument("--max-credits", type=int, default=10)
    a = ap.parse_args(argv)
    c.load_env(os.path.join(c.HERE, ".env"))
    roots = c.listed_roots()
    if not roots:
        print("No domains: domains.json is missing or empty.")
        return 1
    try:
        info = c.shodan_get("api-info")
    except Exception as e:
        print("API request FAILED:", getattr(e, "code", type(e).__name__))
        return 1
    print("Plan:", info.get("plan"), "| query credits left:", info.get("query_credits"))
    print(f"Counting {len(roots)} domains (about {len(roots) * c.SHODAN_PAUSE / 60:.0f} minutes)...")
    counts = {r["name"]: r["count"] for r in c.shodan_listed_counts()}
    found = [d for d, n in counts.items() if n]
    failed = [d for d, n in counts.items() if n is None]
    done = set()
    records = {}
    if os.path.exists(OUT):                         # keep what earlier runs saved
        with open(OUT, encoding="utf-8-sig", newline="") as f:
            records = {(r[2], r[4]): r for r in list(csv.reader(f))[1:] if len(r) == len(COLS)}
        if not a.refresh and os.path.exists(DONE):
            done = set(json.load(open(DONE, encoding="utf-8")))
    todo = [d for d in found if d not in done]
    print("Estimated credits for the rest:", sum(math.ceil(counts[d] / 100) for d in todo))
    used, stopped = 0, None
    if a.run:
        budget = min(a.max_credits, info.get("query_credits") or 0)
        for dom in todo:
            pages = math.ceil(counts[dom] / 100)
            page = 1
            while page <= pages and used < budget and not stopped:
                try:
                    body = c.shodan_get("shodan/host/search", query="hostname:" + dom, page=page)
                except Exception as e:
                    stopped = str(getattr(e, "code", type(e).__name__))
                    break
                used += 1
                for m in body["matches"]:
                    add(records, dom, roots[dom], m)
                page += 1
            if page > pages:
                done.add(dom)
            if stopped or used >= budget:
                break
    status = lambda d: ("request failed" if counts[d] is None else "no results" if not counts[d]
                        else "downloaded" if d in done else "has results, not fully downloaded")
    try:
        write(SUMMARY, ["domain", "sector", "results", "status"],
              [[d, roots[d], "Unavailable" if counts[d] is None else counts[d], status(d)] for d in sorted(counts)])
        if records:
            write(OUT, COLS, sorted(records.values()))
            json.dump(sorted(done), open(DONE, "w", encoding="utf-8"))
    except OSError as e:
        print("Could NOT save (is the CSV open in Excel?):", e)
        return 1
    print(f"\nDomains listed: {len(roots)} | queried successfully: {len(roots) - len(failed)} | failed: {len(failed)}")
    print(f"Domains with results: {len(found)} | fully downloaded: {len(done & set(found))}")
    print(f"Unique records saved: {len(records)} | credits used (estimate): {used}")
    if stopped:
        print("Download stopped by an API error:", stopped)
    print("Summary:", SUMMARY)
    print("Records:", OUT if records else "none saved")
    return 1 if stopped or len(failed) == len(roots) else 0

if __name__ == "__main__":
    sys.exit(main())
