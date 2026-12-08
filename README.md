# Risk-Aware Vulnerability Triage & Remediation Pipeline

## Problem

Vulnerability scanners (Grype, Trivy, GCP Container Analysis, etc.) are good
at *finding* CVEs and bad at telling you what to do about them. A typical
scan against a real service returns hundreds of findings ranked by CVSS,
which produces two failures at once:

1. **Alert fatigue** — most CVSS 9+ findings are never actually exploited,
   so teams stop trusting the severity field and everything gets triaged
   manually, which is slow.
2. **Misprioritization** — CVSS measures theoretical severity, not
   real-world likelihood or actual blast radius on *your* infrastructure.
   A "critical" CVE on an air-gapped dev box with no IAM permissions is
   often less urgent than a "high" CVE on an internet-facing prod service
   with broad IAM scopes.

The result: teams spend human review time on the wrong findings, and the
findings that matter most don't get fixed fast enough.

## Approach

This pipeline re-ranks and routes findings using signals that map to
actual risk, then flags the ones that don't need a human at all for
auto-remediation:

```
scan (grype/trivy/GCP Container Analysis)
  -> enrich   : attach EPSS (exploit probability) + CISA KEV (actively exploited?)
  -> score    : composite risk = f(CVSS, EPSS, KEV, exposure/blast-radius)
  -> route    : AUTO_REMEDIATE | FAST_TRACK (human, urgent) | BACKLOG (human, normal)
```

The **exposure/blast-radius score** is the piece that matters most and is
usually missing from off-the-shelf scanners. It applies IAM thinking to
vulnerability management: reachability (internet-facing?), environment
(prod/staging/dev), and what the asset's *service account can actually do*
if compromised (broad `cloud-platform` scope vs. narrow read-only scope).
Two identical CVEs on two different assets should not get the same
priority, and CVSS alone can't tell them apart.

## Quick start

```bash
git clone https://github.com/Subair206/risk-aware-vuln-triage.git
cd risk-aware-vuln-triage
python3 src/main.py          # offline, uses cached threat intel
python3 src/main.py --live   # pulls current EPSS + CISA KEV data
```

No dependencies beyond the Python 3 standard library.

## Result on the sample dataset

- 6 findings in, 3 routed to auto-remediation with no human review (50% of the queue)
- CVE-2024-3094 (xz-utils, CVSS 10.0) ranked *below* CVE-2023-44487 (gRPC,
  CVSS 7.5) because the gRPC CVE is on CISA's actively-exploited list and
  xz-utils isn't. This is the concrete example of why CVSS-only ranking
  misleads teams.
- The 2 FAST_TRACK findings are exactly the ones with high EPSS + KEV +
  internet-facing + broad IAM scope, the combination that should actually
  page someone.

## Design tradeoffs

- **Auto-remediation is conservative on purpose.** Anything touching a
  major version bump, or an internet-facing prod asset, is routed to a
  human even if a fix exists. Missing an auto-fixable case is cheaper than
  an automated PR breaking prod.
- **Weights are hand-set, not learned.** Explainable linear weights beat a
  black-box model here: in a security review, being able to say "this
  ranked higher because of X" matters more than marginal accuracy. At scale
  this would evolve to use feedback loops (e.g., did the auto-remediated PR
  merge without incident?).
- **Exposure scoring is a proxy.** In production it would pull from a live
  asset/IAM source (e.g., GCP Cloud Asset Inventory, IAM Recommender, or AWS
  equivalents) instead of static JSON. The interesting question is *which*
  exposure signals are cheap to compute and shift priority the most.
- **PR automation is stubbed.** The GitHub/Cloud Build API call is
  boilerplate; the real design work is the routing logic that decides what
  is safe to touch automatically.

## Roadmap

- Pull exposure data from live cloud asset and IAM APIs
- Wire up real PR creation for AUTO_REMEDIATE findings
- Ingest multiple scanner outputs in one run
- Feedback loop on auto-remediation outcomes to tune weights

## Files

- `src/enrich.py` — EPSS + CISA KEV enrichment (falls back to cached data if APIs are unreachable)
- `src/score.py` — composite risk scoring, including exposure/blast-radius logic
- `src/remediate.py` — routing logic (auto-remediate vs. fast-track vs. backlog)
- `src/main.py` — orchestrates the pipeline and prints the report
- `data/sample_scan.json` — sample scanner output (stands in for Grype/Trivy/GCP Container Analysis)
- `data/assets.json` — asset exposure and IAM scope (stand-in for a live asset/IAM inventory)
- `data/threat_intel_cache.json` — cached EPSS + KEV data so the demo runs offline

## Author

Subair Dirie — [GitHub](https://github.com/Subair206) · [LinkedIn](https://linkedin.com/in/subair-dirie-46139510b)
