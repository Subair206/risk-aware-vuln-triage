"""Composite risk scoring: CVSS + EPSS + KEV + exposure/blast radius.

Weights are hand-set and linear on purpose, so every rank is explainable:
"this ranked higher because it's on KEV and the asset is internet-facing with a broad IAM scope."
"""

WEIGHTS = {"cvss": 0.20, "epss": 0.25, "kev": 0.30, "exposure": 0.25}

ENVIRONMENT = {"prod": 1.0, "staging": 0.5, "dev": 0.2}
IAM_SCOPE = {"broad": 1.0, "read_only": 0.3, "none": 0.0}  # what a compromised service account can do


def exposure_score(asset):
    """Blast radius of the asset: reachability, environment, and IAM scope."""
    reach = 1.0 if asset["internet_facing"] else 0.2
    env = ENVIRONMENT[asset["environment"]]
    iam = IAM_SCOPE[asset["iam_scope"]]
    return round((reach + env + iam) / 3, 3)


def score(findings, assets):
    for f in findings:
        asset = assets[f["asset"]]
        f["exposure"] = exposure_score(asset)
        f["asset_info"] = asset
        parts = {
            "cvss": WEIGHTS["cvss"] * f["cvss"] / 10,
            "epss": WEIGHTS["epss"] * f["epss"],
            "kev": WEIGHTS["kev"] * (1.0 if f["kev"] else 0.0),
            "exposure": WEIGHTS["exposure"] * f["exposure"],
        }
        f["risk"] = round(sum(parts.values()), 3)
        f["why"] = max(parts, key=parts.get)  # biggest single driver, for the report
    return sorted(findings, key=lambda f: f["risk"], reverse=True)
