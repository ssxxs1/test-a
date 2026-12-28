from __future__ import annotations

from typing import Any


class GuardError(RuntimeError):
    pass


def needs_baseline_review(identity, baseline):
    if not baseline:
        return True
    previous = baseline.get("identity", {})
    # Dynamic upstream changes remain subject to normal release guards.
    keys = ("policy_version", "processor_version", "sources_version", "dependency_identity")
    return (any(identity.get(k) != previous.get(k) for k in keys) or
            identity.get("source_canonical_hashes", {}).get("BlockDNS") !=
            previous.get("source_canonical_hashes", {}).get("BlockDNS"))


def verify_baseline(current: dict[str, Any], baseline: dict[str, Any] | None, policy: dict[str, Any], allow_anomaly: bool, initialize: bool) -> list[str]:
    for source, stats in current["source_summary"].items():
        if not stats["parsed_rules"]:
            raise GuardError(f"{source}: zero usable rules")
    for name, output in current["outputs"].items():
        if not 0 < output["TOTAL"] <= policy["rule_limits"]["max"]:
            raise GuardError(f"{name}: invalid output size")
    for source, summary in current["source_summary"].items():
        candidates = summary["candidate_lines"]
        rejected = sum(summary["rejections"].values())
        if initialize and candidates and rejected * 100 > policy["release_guards"]["max_rejection_rate_pct"] * candidates:
            raise GuardError(f"{source}: excessive rejection rate during baseline initialization")
    if initialize:
        return []
    if baseline is None:
        raise GuardError("No approved baseline exists; run a reviewed initialize_baseline workflow first")
    if needs_baseline_review(current["identity"], baseline):
        raise GuardError("Version or local DNS rules changed. Review the preview and supply its run ID.")
    prior_identity = baseline.get("identity", {})
    current_identity = current.get("identity", {})
    mapping = {
        "policy_hash": ("policy_version", "scripts/rule_policy.json"),
        "sources_hash": ("sources_version", "scripts/sources.json"),
        "processor_hash": ("processor_version", "scripts/process_rules.py (PROCESSOR_VERSION)"),
        "dependency_identity": ("requirements.txt", "requirements.txt"),
    }
    for key in ("policy_hash", "sources_hash", "processor_hash", "dependency_identity"):
        if current_identity.get(key) != prior_identity.get(key):
            hint_ver, file_path = mapping.get(key, (key, "config"))
            curr_ver = current_identity.get(hint_ver, "N/A")
            raise GuardError(
                f"{key} changed without a version upgrade. "
                f"Hint: Increment '{hint_ver}' (current: {curr_ver}) in {file_path} "
                f"or run with --initialize-baseline after review."
            )
    warnings: list[str] = []
    guards = policy["release_guards"]
    pct = guards["output_total_change_pct"]
    for profile, summary in current["outputs"].items():
        old = baseline.get("outputs", {}).get(profile, {}).get("TOTAL", 0)
        new = summary["TOTAL"]
        if old and abs(new - old) / old * 100 > pct:
            warnings.append(f"{profile} total changed from {old} to {new}")
    prior_sources = baseline["source_summary"]
    if set(current["source_summary"]) != set(prior_sources):
        raise GuardError("Source set differs from baseline")
    for name, stats in current["source_summary"].items():
        old = prior_sources[name]["parsed_rules"]
        new = stats["parsed_rules"]
        if abs(new - old) * 100 > guards["source_parsed_change_pct"] * old:
            warnings.append(f"{name} parsed count changed from {old} to {new}")
    old = sum(baseline["safety_rejections"].values())
    new = sum(current["safety_rejections"].values())
    if abs(new - old) * 100 > guards["safety_rejection_change_pct"] * old:
        warnings.append(f"safety rejections changed from {old} to {new}")
    old_roots = set(baseline.get("root_suffixes", []))
    new_roots = set(current.get("root_suffixes", []))
    if guards.get("block_new_root_suffix") and new_roots - old_roots:
        warnings.append("new eTLD+1 HOST-SUFFIX rules: " + ", ".join(sorted(new_roots - old_roots)[:20]))
    for source, summary in current["source_summary"].items():
        candidates = summary["candidate_lines"]
        rejected = sum(summary["rejections"].values())
        if candidates and rejected / candidates * 100 > guards["max_rejection_rate_pct"]:
            warnings.append(f"{source} rejection rate exceeds guard")
    if warnings and not allow_anomaly:
        raise GuardError("Publish guards blocked output: " + "; ".join(warnings))
    return warnings
