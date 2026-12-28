"""Offline replay of labelled domain observations. Prints aggregate counts only."""
import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path

from rules.config import load_config
from rules.rankings import load_snapshot, rank_map
from rules.normalize import covered_by_suffix, normalize_domain

FILES = ("Clash_Unified.yaml", "QX_Universal.list")


def read_rules(path):
    rules = defaultdict(set)
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip().removeprefix("- ")
        if line.startswith(("#", "payload:")) or not line:
            continue
        kind, value, *_ = line.split(",")
        rules[kind.replace("DOMAIN", "HOST").replace("IP-CIDR6", "IP6-CIDR")].add(value)
    if not rules:
        raise ValueError("empty provider")
    return rules


def matches(rules, domain):
    return bool(domain in rules["HOST"] or covered_by_suffix(domain, rules["HOST-SUFFIX"])
                or any(word in domain for word in rules["HOST-KEYWORD"]))


def protected_domains(directory):
    policy = load_config(Path(__file__).resolve().parents[1]).policy
    ranks = rank_map(load_snapshot(directory / "rankings.json"), policy["platform_aliases"])
    dedicated = set(policy["ad_network_domains"]) | {
        i["value"] for i in policy["domain_evidence_catalog"] if i["match"] == "suffix"}
    return ranks, dedicated, {
        "ProtectedRoots": ranks.keys() - dedicated,
        "Exclusions": {x.strip().strip(".").lower() for x in policy["domain_exclusions"]},
    }


def evaluate(directory, samples):
    providers = {name: read_rules(directory / name) for name in FILES}
    metrics = {name: Counter() for name in FILES}
    for index, row in enumerate(csv.DictReader(samples), 2):
        domain, _, error = normalize_domain(row.get("domain") or "")
        label = row.get("expected")
        count = int(row.get("count", "1"))
        dns = row.get("mosdns", "")
        if error or label not in ("block", "allow") or count <= 0 or dns not in ("", "0", "1"):
            raise ValueError(f"Invalid sample on line {index}")
        for name, rules in providers.items():
            stats = metrics[name]
            hit = matches(rules, domain)
            stats[label] += count
            if dns:
                stats["dns_labelled"] += count
                if label == "block":
                    stats["dns_block_samples"] += count
                    if dns == "1":
                        stats["dns_hits"] += count
                    if hit or dns == "1":
                        stats["combined_hits"] += count
                    else:
                        stats["missed_by_both"] += count
                elif hit or dns == "1":
                    stats["combined_false_positives"] += count
            if hit:
                stats["hits" if label == "block" else "false_positives"] += count
                if dns and label == "block":
                    stats["overlap" if dns == "1" else "additional"] += count
    for name, stats in metrics.items():
        if not stats:
            raise ValueError("No samples")
        if stats["dns_labelled"]:
            for key in ("additional", "overlap", "dns_hits", "combined_hits", "missed_by_both", "combined_false_positives"):
                stats.setdefault(key, 0)
            total = stats["dns_block_samples"]
            stats["combined_hits_pct"] = round(100 * stats["combined_hits"] / total, 2) if total else None
        stats.setdefault("hits", 0)
        stats.setdefault("false_positives", 0)
        for key, total in (("hits", "block"), ("false_positives", "allow")):
            stats[key + "_pct"] = round(100 * stats[key] / stats[total], 2) if stats[total] else None
    return metrics


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=Path)
    parser.add_argument("--directory", type=Path, default=Path("preview-dist"))
    parser.add_argument("--strict", action="store_true", help="Fail on a missed or falsely blocked sample")
    args = parser.parse_args()
    if args.strict:
        clash, qx = (read_rules(args.directory / f) for f in FILES)
        if clash != qx or (args.directory / FILES[1]).read_bytes() != (args.directory / "QX_Compact.list").read_bytes():
            raise SystemExit("Provider mismatch")
        dns = read_rules(Path(__file__).with_name("BlockDNS.list"))
        if any(not values <= clash[kind] for kind, values in dns.items()):
            raise SystemExit("BlockDNS entries missing")
        _, _, protected = protected_domains(args.directory)
        for group, hosts in protected.items():
            if any(matches(clash, host) for host in hosts):
                raise SystemExit(f"Unexpected match in {group}")
    with args.samples.open(encoding="utf-8-sig", newline="") as stream:
        scores = evaluate(args.directory, stream)
    print(json.dumps(scores, indent=2))
    if args.strict and any(s["hits"] != s["block"] or s["false_positives"] for s in scores.values()):
        raise SystemExit(1)
