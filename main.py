"""Run the pipeline: scan -> enrich -> score -> route, then print a report."""
import argparse
import json
from collections import Counter
from pathlib import Path

from enrich import enrich
from remediate import open_fix_pr, route
from score import score

DATA = Path(__file__).resolve().parent.parent / "data"


def main():
    parser = argparse.ArgumentParser(description="Risk-aware vulnerability triage")
    parser.add_argument("--scan", default=DATA / "sample_scan.json", help="scanner output JSON")
    parser.add_argument("--live", action="store_true", help="fetch current EPSS + CISA KEV data")
    args = parser.parse_args()

    findings = json.load(open(args.scan))["findings"]
    assets = json.load(open(DATA / "assets.json"))

    findings, source = enrich(findings, live=args.live)
    ranked = score(findings, assets)

    print(f"\nRisk-aware triage: {len(ranked)} findings (threat intel: {source})\n")
    print(f"{'#':<3}{'CVE':<17}{'package':<12}{'CVSS':>5}{'EPSS':>6}{'KEV':>5}{'expo':>6}{'risk':>6}  route")
    print("-" * 82)
    routes = Counter()
    prs = []
    for i, f in enumerate(ranked, 1):
        decision, reason = route(f)
        routes[decision] += 1
        if decision == "AUTO_REMEDIATE":
            prs.append(open_fix_pr(f))
        kev = "yes" if f["kev"] else "-"
        print(f"{i:<3}{f['cve']:<17}{f['package']:<12}{f['cvss']:>5.1f}{f['epss']:>6.2f}{kev:>5}"
              f"{f['exposure']:>6.2f}{f['risk']:>6.2f}  {decision} ({reason})")

    total = len(ranked)
    auto = routes["AUTO_REMEDIATE"]
    print(f"\nSummary: {auto}/{total} auto-remediated ({auto / total:.0%} of queue), "
          f"{routes['FAST_TRACK']} fast-track, {routes['BACKLOG']} backlog")
    for line in prs:
        print("  " + line)

    # Call out every pair where CVSS-only ranking would have gotten the order backwards.
    pos = {f["cve"]: i for i, f in enumerate(ranked)}
    flips = [(a, b) for a in ranked for b in ranked
             if a["cvss"] > b["cvss"] and pos[a["cve"]] > pos[b["cve"]] and b["kev"] and not a["kev"]]
    if flips:
        print("\nWhere CVSS-only ranking misleads:")
        for a, b in flips:
            print(f"  {a['package']} (CVSS {a['cvss']}) ranks below {b['package']} (CVSS {b['cvss']}): "
                  f"{b['package']} is on CISA KEV and sits on an exposed asset; {a['package']} isn't.")

if __name__ == "__main__":
    main()
