"""Route each finding: AUTO_REMEDIATE, FAST_TRACK (urgent human), or BACKLOG (normal human)."""

FAST_TRACK_RISK = 0.70


def _major(version):
    return version.split(".")[0]


def route(f):
    a = f["asset_info"]
    exposed_prod = a["internet_facing"] and a["environment"] == "prod"
    major_bump = _major(f["installed"]) != _major(f["fixed_in"])

    if f["risk"] >= FAST_TRACK_RISK or (f["kev"] and exposed_prod):
        return "FAST_TRACK", "actively exploited or high risk on an exposed prod asset"
    # Conservative on purpose: an automated PR that breaks prod costs more than a missed auto-fix.
    if f["fixed_in"] and not major_bump and not exposed_prod:
        return "AUTO_REMEDIATE", f"safe patch/minor bump {f['installed']} -> {f['fixed_in']}"
    reason = "major version bump needs review" if major_bump else "needs human review"
    return "BACKLOG", reason


def open_fix_pr(f):
    """Stub: in production this calls the GitHub / Cloud Build API to open a dependency-bump PR."""
    return f"[stub] would open PR: bump {f['package']} {f['installed']} -> {f['fixed_in']} on {f['asset']}"
