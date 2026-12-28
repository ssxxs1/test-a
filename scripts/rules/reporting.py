from __future__ import annotations

import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .models import Rule, SourceResult
from .normalize import format_rule, normalize_domain
from .parse import records_json
from .rankings import encode

CLASH_TYPES = {"HOST": "DOMAIN", "HOST-SUFFIX": "DOMAIN-SUFFIX", "HOST-KEYWORD": "DOMAIN-KEYWORD", "IP-CIDR": "IP-CIDR", "IP6-CIDR": "IP-CIDR6", "GEOIP": "GEOIP"}


def counts(rules: list[Rule]) -> Counter:
    return Counter(rule.rule_type for rule in rules)


def qx_text(name: str, rules: list[Rule], policy: str) -> str:
    c = counts(rules)
    lines = [f"# NAME: {name}", f"# HOST: {c['HOST']}", f"# HOST-SUFFIX: {c['HOST-SUFFIX']}", f"# HOST-KEYWORD: {c['HOST-KEYWORD']}", f"# IP-CIDR: {c['IP-CIDR'] + c['IP6-CIDR']}", f"# GEOIP: {c['GEOIP']}", f"# USER-AGENT: {c['USER-AGENT']}", f"# TOTAL: {len(rules)}"]
    lines.extend(format_rule(rule, policy) for rule in rules)
    return "\n".join(lines) + "\n"


def clash_text(name: str, rules: list[Rule]) -> str:
    unsupported = sum(rule.rule_type == "USER-AGENT" for rule in rules)
    supported = [rule for rule in rules if rule.rule_type in CLASH_TYPES]
    c = counts(supported)
    lines = [f"# NAME: {name}", f"# DOMAIN: {c['HOST']}", f"# DOMAIN-SUFFIX: {c['HOST-SUFFIX']}", f"# DOMAIN-KEYWORD: {c['HOST-KEYWORD']}", f"# IP-CIDR: {c['IP-CIDR'] + c['IP6-CIDR']}", f"# GEOIP: {c['GEOIP']}", f"# UNSUPPORTED-USER-AGENT: {unsupported}", f"# TOTAL: {len(supported)}", "payload:"]
    for rule in supported:
        fields = [CLASH_TYPES[rule.rule_type], rule.value]
        # IP 类规则强制注入 no-resolve，防止 Clash 触发不必要的 DNS 反查导致隐私泄漏
        if rule.rule_type in {"IP-CIDR", "IP6-CIDR"} or "no-resolve" in rule.modifiers:
            if "no-resolve" not in fields:
                fields.append("no-resolve")
        lines.append("  - " + ",".join(fields))
    return "\n".join(lines) + "\n"


def _sha(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def write_outputs(directory: Path, profiles: dict[str, list[Rule]], results: list[SourceResult], policy: dict, identity: dict, baseline: dict | None, approval: dict | None, selection_summary: dict) -> dict:
    directory.mkdir(parents=True, exist_ok=True)
    policy_name = policy["qx_policy"]
    if profiles["clash_full"] != profiles["qx_universal"]:
        raise ValueError("Provider selection differs")
    snapshot = policy["ranking_snapshot"]
    qx = qx_text("QX_Universal", profiles["qx_universal"], policy_name)
    files = {
        "rankings.json": encode(snapshot),
        "QX_Universal.list": qx,
        "QX_Compact.list": qx,  # Legacy subscription path, byte-for-byte alias.
        "Clash_Unified.yaml": clash_text("Clash_Unified", profiles["clash_full"]),
    }
    record_lines = []
    for result in results:
        # The supplemental list is large. Keep only reviewed candidates and selections.
        records = result.records
        if result.source.format == "domains":
            records = [r for r in records if r.score is not None or "kept" in r.decisions.values()]
        record_lines.extend(records_json(records))
    files["rule_decisions.jsonl"] = "\n".join(sorted(record_lines)) + "\n"
    safety = Counter(record.reason for result in results for record in result.records if record.reason)
    source_summary = {result.source.source_id: {"candidate_lines": result.candidate_lines, "parsed_rules": result.parsed_rules, "rejections": result.rejection_counts, "canonical_events_hash": result.canonical_events_hash, "raw_content_hash": result.raw_content_hash} for result in results}
    output_counts = {name: dict(counts(rules)) | {"TOTAL": len(rules)} for name, rules in profiles.items()}
    dns_rules = {record.rule for result in results if result.source.role == "dns_bypass" for record in result.records if record.rule}
    dns_retained = {name: len(dns_rules & set(rules)) for name, rules in profiles.items()}
    if any(r.source.role == "dns_bypass" and r.rejection_counts for r in results):
        raise ValueError("BlockDNS contains rejected records")
    if any(count != len(dns_rules) for count in dns_retained.values()):
        raise ValueError("BlockDNS conflicts with protected domains or contains unsupported rules")
    report = ["# Rule Processing Report", "", "## Output rules", ""]
    for name, summary in output_counts.items():
        selection = selection_summary[name]
        report.append(f"- `{name}`: actual={summary['TOTAL']}, target={selection['target']}, max={selection['max']}; reserved DNS={selection['reserved']}; eligible={selection['eligible']}")
        report.append("  - tiers: " + ", ".join(f"{key}={value}" for key, value in sorted(selection.items()) if key.startswith("tier")))
        report.append("  - " + ", ".join(f"{k}={v}" for k, v in sorted(summary.items()) if k != "TOTAL"))
    for result in results:
        if result.source.format not in ("mihomo-domain", "domains"):
            continue
        others = {r.rule for other in results if other is not result for r in other.records}
        unique = {r.rule for r in result.records if r.rule} - others
        report.append(f"- {result.source.source_id} exclusive input rules retained: " +
                      ", ".join(f"{k}={len(unique.intersection(v))}" for k, v in profiles.items()))
    report.extend(["", "## Public rankings", "",
                   f"- Snapshot {snapshot['date']}, SHA-256 {identity['ranking_hash']}",
                   "- Tranco top 2000 and ChinaZ top 500. Positions refer to websites, not app usage.",
                   f"- Ranked registrable domains including aliases: {len(policy['ranks'])}",
                   f"- Selected by best rank (rule counts, not recall): {selection['rank_counts']}",
                   f"- Retained rules supported by multiple source groups: {selection['multi_source']}"])
    report.extend(["", "## BlockDNS passthrough", ""])
    report.append(f"- Normalized source rules: {len(dns_rules)}")
    for name, retained in dns_retained.items(): report.append(f"- `{name}` retained: {retained}/{len(dns_rules)}")
    report.extend(["", "## Sources", ""])
    for name, summary in source_summary.items(): report.append(f"- `{name}`: candidates={summary['candidate_lines']}, parsed={summary['parsed_rules']}, canonical={summary['canonical_events_hash']}")
    report.extend(["", "## Safety rejections", ""] + [f"- `{reason}`: {count}" for reason, count in sorted(safety.items())])
    if approval: report.extend(["", "## Manual approval", "", f"- {approval['reason']}"])
    files["Rule_Report.md"] = "\n".join(report) + "\n"
    baseline_data = {"identity": identity, "outputs": output_counts, "source_summary": source_summary, "safety_rejections": dict(safety), "root_suffixes": sorted(rule.value for rule in profiles["clash_full"] if rule.rule_type == "HOST-SUFFIX" and normalize_domain(rule.value)[1] == rule.value), "approval": approval}
    files["rule_baseline.json"] = json.dumps(baseline_data, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    for name, text in files.items(): (directory / name).write_text(text, encoding="utf-8")
    manifest = {"built_at": datetime.now(timezone.utc).isoformat(), "identity": identity, "files": {name: _sha((directory / name).read_bytes()) for name in sorted(files)}, "managed_files": sorted([*files, "manifest.json"]), "baseline_exists": baseline is not None}
    (directory / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return baseline_data
