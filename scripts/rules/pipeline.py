from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict

from .config import policy_items
from .models import Rule, SourceConfig, SourceRecord, SourceResult
from .normalize import covered_by_suffix, normalize_domain, structural_random_reasons

TYPE_ORDER = {"HOST": 1, "HOST-SUFFIX": 2, "HOST-KEYWORD": 3, "IP-CIDR": 4, "IP6-CIDR": 5, "GEOIP": 6, "USER-AGENT": 7}
PROFILES = ("clash_full", "qx_universal")


def evidence_score(rank, source_count, *, sdk=False, ad=False, tracking=False, frozen=False):
    popularity = 0 if not rank else 30 if rank <= 100 else 20 if rank <= 500 else 10
    consensus = 35 if source_count >= 3 else 25 if source_count == 2 else 0
    signal = 40 if sdk else 25 if ad else 20 if tracking else 10
    return popularity + consensus + signal - (15 if frozen and source_count == 1 else 0)


def _group(results):
    grouped = defaultdict(list)
    consensus = {x.source.source_id: x.source.consensus_group or x.source.source_id
                 for x in results if x.source.participates_in_consensus}
    for result in results:
        for record in result.records:
            if record.rule:
                grouped[record.rule].append(record)
    for records in grouped.values():
        sources = sorted({consensus[r.source] for r in records if r.source in consensus})
        for record in records:
            record.consensus_sources = sources
    return grouped


def _ancestors(value):
    parts = value.split(".")
    for i in range(len(parts)):
        yield ".".join(parts[i:])


def _reduce(rules, reserved):
    result = set(rules)
    suffixes = {r.value for r in result if r.rule_type == "HOST-SUFFIX"}
    for rule in sorted(result, key=lambda r: (TYPE_ORDER[r.rule_type], r.value)):
        if rule in reserved or rule.rule_type not in {"HOST", "HOST-SUFFIX"}:
            continue
        cover = any(d in suffixes for d in _ancestors(rule.value) if d != rule.value or rule.rule_type == "HOST")
        if cover:
            result.discard(rule)
    ip_rules = [r for r in result if r.rule_type in {"IP-CIDR", "IP6-CIDR"}]
    if ip_rules:
        ip_groups = defaultdict(list)
        for r in ip_rules:
            ip_groups[(r.rule_type, tuple(sorted(r.modifiers)))].append(r)
        for (rtype, mods), grp_rules in ip_groups.items():
            parsed_nets = [(r, ipaddress.ip_network(r.value)) for r in grp_rules]
            # CIDR intervals are either disjoint or nested. Visit parents first.
            parsed_nets.sort(key=lambda pair: (int(pair[1].network_address), pair[1].prefixlen))
            end = -1
            for r, net in parsed_nets:
                if int(net.broadcast_address) <= end:
                    if r not in reserved:
                        result.discard(r)
                else:
                    end = int(net.broadcast_address)
    return result


def _catalog_data(rule, raw_catalog):
    matched = []
    for item in raw_catalog:
        if item["match"] == "suffix" and (rule.value == item["value"] or rule.value.endswith("." + item["value"])):
            matched.append(item)
        elif item["match"] != "suffix" and rule.rule_type == "HOST" and rule.value == item["value"]:
            matched.append(item)
    return matched


def _public_web_candidates(results, policy):
    """Use distinct subdomains from public advertising feeds, never client history."""
    by_domain = defaultdict(set)
    for result in results:
        if result.source.role != "advertising" or result.source.format == "domains":
            continue
        for record in result.records:
            rule, root = record.rule, record.registrable_domain
            if rule and root and rule.value != root:
                by_domain[root].add(rule.value)
    patterns = [re.compile(p) for p in policy.get("common_endpoint_patterns", [])]
    return {host for hosts in by_domain.values() if len(hosts) >= 2 for host in hosts
            if any(p.fullmatch(host.split(".", 1)[0]) for p in patterns)}


def _select(grouped, sources, policy, rd_sources, public_web):
    limit = policy["rule_limits"]
    raw_catalog = policy["domain_evidence_catalog"]
    web_labels, mobile_labels = set(policy["web_label_categories"]), set(policy["mobile_sdk_labels"])
    excluded_labels = set(policy["label_pattern_exclusions"])
    web_patterns = [re.compile(value) for value in policy["web_label_patterns"]]
    kw_root_patterns = [re.compile(value) for value in policy.get("keyword_root_patterns", [])]
    domain_exclusions = {e.strip().strip(".").lower() for e in policy.get("domain_exclusions", [])}
    allowed_keywords = {item.value.lower() for item in policy_items(policy, "keyword_allowlist")} if "keyword_allowlist" in policy else set()
    reserved, candidates, reasons, tier_counts = set(), {1: [], 2: [], 3: []}, {}, defaultdict(int)
    tier3 = policy["tier3_policy"]
    ranks = policy.get("ranks", {})
    sensitive = set(policy.get("protected_labels", []))
    web_ad_labels = set(policy.get("web_ad_labels", []))
    networks = set(policy.get("ad_network_domains", []))
    endpoints = set(policy.get("sdk_endpoints", []))
    common_patterns = [re.compile(p) for p in policy.get("common_endpoint_patterns", [])]
    protected = {parent: ex for ex in sorted(domain_exclusions) for parent in _ancestors(ex)}
    catalog_domains = {item["value"] for item in raw_catalog}
    dedicated = networks | {i["value"] for i in raw_catalog if i["match"] == "suffix"}
    protected_roots = ranks.keys() - dedicated
    for rule, records in grouped.items():
        if rule.rule_type in {"HOST", "HOST-SUFFIX"} and domain_exclusions:
            rule_val = rule.value.lower().strip(".")
            matched_exclusion = covered_by_suffix(rule_val, domain_exclusions)
            if rule.rule_type == "HOST-SUFFIX" and not matched_exclusion:
                matched_exclusion = protected.get(rule_val)
            if matched_exclusion:
                reasons[rule] = f"domain_exclusion:{matched_exclusion}"
                continue
        if rule.rule_type == "HOST-KEYWORD":
            rule_kw = rule.value.lower().strip(".")
            if any(rule.value in ex for ex in domain_exclusions) or any(rule.value in root for root in protected_roots):
                reasons[rule] = f"domain_exclusion:{rule_kw}"
                continue
            if rule_kw in allowed_keywords:
                priority = 990
            elif len(rule_kw) >= 5 and "." not in rule_kw and any(p.fullmatch(rule_kw) for p in kw_root_patterns):
                priority = 985
            else:
                reasons[rule] = "keyword_not_admissible"
                continue
            reasons[rule] = "tier1:keyword"
            candidates[1].append(((-priority, TYPE_ORDER[rule.rule_type], len(rule.value), rule.value), rule))
            tier_counts["tier1_eligible"] += 1
            continue
        dns = any(sources[r.source].role == "dns_bypass" for r in records if r.source in sources)
        if dns and rule.rule_type in {"HOST", "HOST-SUFFIX", "IP-CIDR", "IP6-CIDR"}:
            reserved.add(rule); reasons[rule] = "tier1_dns_passthrough"; continue
        if rule.rule_type not in {"HOST", "HOST-SUFFIX"}:
            reasons[rule] = "only_local_dns_may_supply_ip"
            continue
        root = records[0].registrable_domain or normalize_domain(rule.value)[1]
        rank = ranks.get(root)
        if rule.rule_type == "HOST-SUFFIX" and rule.value == root and root not in dedicated:
            reasons[rule] = "unreviewed_root_suffix"
            continue
        if rule.value in protected_roots:
            reasons[rule] = "protected_main_site"
            continue
        sublabels = set(rule.value.removesuffix("." + root).split(".")) if root and root != rule.value else set()
        if sensitive & sublabels:
            reasons[rule] = "protected_service"
            continue
        network = covered_by_suffix(rule.value, networks)
        endpoint = rule.rule_type == "HOST" and rule.value in endpoints
        count = len(records[0].consensus_sources)
        consensus = count >= 2
        exact_ad_label = rule.value.split(".", 1)[0] in web_ad_labels
        web_ad = ((rule.value in public_web or exact_ad_label) and
                  any(sources[r.source].role == "advertising" for r in records))
        known = covered_by_suffix(rule.value, catalog_domains)
        if not (rank or network or endpoint or known or web_ad or consensus):
            reasons[rule] = "outside_public_scope"
            continue
        catalog = _catalog_data(rule, raw_catalog) if known else []
        labels = sublabels - excluded_labels
        pattern_web = {label for label in labels if any(p.fullmatch(label) for p in web_patterns)}
        common_signal = any(p.fullmatch(label) for label in labels for p in common_patterns)
        strong = labels & (web_labels | mobile_labels) or pattern_web or common_signal
        approved = bool(catalog or network or endpoint)
        if structural_random_reasons(rule.value, policy["random_domain_policy"]) and not (approved or consensus):
            reasons[rule] = "structural_random"
            continue
        if approved:
            tier = 1
        elif web_ad or (strong and (rank or consensus)):
            tier = 2
        elif (rank and rank <= 500 and labels.intersection(tier3["label_vocabulary"])
              and not labels.intersection(tier3["excluded_labels"])):
            tier = 3
        else:
            reasons[rule] = "insufficient_evidence"
            continue
        consensus_count = count
        score = evidence_score(
            rank, count, sdk=approved or bool(labels & mobile_labels),
            ad=exact_ad_label or any(re.fullmatch(r"ad(?:s|x|server|service|log|click|mob|sdk|vertising)?[0-9]*", x) for x in labels),
            tracking=bool(labels & {"tracker", "tracking", "beacon", "pixel", "attribution"}),
            frozen=all(sources[r.source].frozen_sha256 for r in records),
        )
        for record in records:
            record.score, record.rank = score, rank
        rd_source_count = len(rd_sources.get(root, ()))
        priority = max((i.get("priority", 800) for i in catalog), default=800)
        rank_score = (-score, -consensus_count, -rd_source_count, -priority,
                      rule.rule_type != "HOST-SUFFIX", len(rule.value), rule.value)
        candidates[tier].append((rank_score, rule))
        evidence = "catalog" if catalog else "network" if network else "endpoint" if endpoint else "label_or_evidence"
        reasons[rule] = f"tier{tier}:{evidence}"
        tier_counts[f"tier{tier}_eligible"] += 1
    if len(reserved) > limit["max"]: raise ValueError("DNS reservation exceeds max")
    selected = set(reserved)
    rule_tier_map: dict[Rule, int] = {}
    descendants = defaultdict(set)
    active_keywords = set()
    current_suffixes = {r.value for r in selected if r.rule_type == "HOST-SUFFIX"}
    target_cap = limit["target"]
    hard_max = limit["max"]

    # 优化容量调度：质量分梯度平滑录取与弹性缓冲区，避免死板硬截断与分档撕裂
    active_bracket = None
    for tier in (1, 2, 3):
        for rank_score, rule in sorted(candidates[tier]):
            if rule.rule_type in {"HOST", "HOST-SUFFIX"} and rule not in reserved:
                if any(word in rule.value for word in active_keywords):
                    reasons[rule] = "covered_by_active_keyword"
                    continue
                if covered_by_suffix(rule.value, current_suffixes):
                    reasons[rule] = "covered_by_active_suffix"
                    continue
            bracket_key = (tier, rank_score[0], rank_score[1], rank_score[2])
            is_core = (tier == 1) or (rule in grouped and len(grouped[rule][0].consensus_sources) >= 2)
            current_count = len(selected)
            if is_core:
                if current_count >= hard_max:
                    reasons[rule] = f"max_exceeded_tier{tier}"
                    continue
                active_bracket = bracket_key
            else:
                if current_count >= target_cap:
                    soft_cap = limit["soft_max"]
                    if bracket_key != active_bracket or current_count >= soft_cap:
                        reasons[rule] = f"target_reached_tier{tier}"
                        continue
                active_bracket = bracket_key
            selected.add(rule)
            rule_tier_map[rule] = tier
            if rule.rule_type == "HOST-KEYWORD":
                active_keywords.add(rule.value)
            if rule.rule_type == "HOST-SUFFIX":
                current_suffixes.add(rule.value)
                # 动态折叠已被新后缀覆盖的已选非保留子域规则，立即释放预算名额并校准计数
                for existing in list(descendants[rule.value]):
                    for parent in _ancestors(existing.value):
                        descendants[parent].discard(existing)
                    selected.discard(existing)
                    if existing.rule_type == "HOST-SUFFIX":
                        current_suffixes.discard(existing.value)
                    reasons[existing] = "covered_by_active_suffix"
            if rule.rule_type in {"HOST", "HOST-SUFFIX"}:
                for parent in _ancestors(rule.value):
                    descendants[parent].add(rule)
    selected = _reduce(selected, reserved)
    for rule, tier in rule_tier_map.items():
        if rule in selected:
            tier_counts[f"tier{tier}_selected"] += 1
        elif reasons[rule].startswith("tier"):
            reasons[rule] = "covered_by_network"
    summary = {"target": limit["target"], "max": limit["max"], "reserved": len(reserved), "eligible": sum(len(items) for items in candidates.values())}
    ranks_kept = Counter()
    for rule in selected:
        position = grouped[rule][0].rank
        bucket = "unranked/reserved" if not position else "1-100" if position <= 100 else "101-500" if position <= 500 else "501-2000"
        ranks_kept[bucket] += 1
    summary["rank_counts"] = dict(sorted(ranks_kept.items()))
    summary["multi_source"] = sum(len(grouped[r][0].consensus_sources) > 1 for r in selected)
    return sorted(selected, key=lambda r: (TYPE_ORDER[r.rule_type], r.value, tuple(sorted(r.modifiers)))), reasons, summary | dict(tier_counts)


def _sources_map(results):
    sources = {r.source.source_id: r.source for r in results}
    sources["domain_catalog_seed"] = SourceConfig("domain_catalog_seed", "", "catalog", "trusted", False, (), 0, 0)
    return sources


def _group_and_seed(results, policy):
    grouped = _group(results)
    # Narrow an upstream suffix to a reviewed endpoint for mixed-use services.
    for host in policy.get("sdk_endpoints", []):
        exact = Rule("HOST", host)
        if exact in grouped:
            continue
        for parent in _ancestors(host):
            records = grouped.get(Rule("HOST-SUFFIX", parent))
            if records:
                grouped[exact] = [SourceRecord("domain_catalog_seed", 0, f"ENDPOINT,{host}", exact,
                                              "accepted", reason="narrowed_sdk_endpoint")]
                break
    raw_catalog = policy.get("domain_evidence_catalog", [])
    # Incremental feeds must not displace existing catalog seeds with narrower children.
    domains = {r.value for r in grouped if r.rule_type in {"HOST", "HOST-SUFFIX"}}
    base_domains = {rec.rule.value for result in results if result.source.format == "classic"
                    for rec in result.records if rec.rule and rec.rule.rule_type in {"HOST", "HOST-SUFFIX"}}
    parents = {ancestor for value in base_domains for ancestor in _ancestors(value)}
    for item in raw_catalog:
        cat_val = item["value"].lower()
        is_suffix = item.get("match") == "suffix"
        has_match = (cat_val in domains or cat_val in parents) if is_suffix else Rule("HOST", cat_val) in grouped
        if not has_match:
            cat_rule = Rule("HOST-SUFFIX" if is_suffix else "HOST", cat_val)
            seed_record = SourceRecord(
                source="domain_catalog_seed",
                line_number=0,
                original_rule=f"CATALOG,{cat_val}",
                rule=cat_rule,
                status="accepted",
                reason="catalog_seed_injection",
                consensus_sources=[]
            )
            grouped[cat_rule].append(seed_record)
            domains.add(cat_val)
            parents.update(_ancestors(cat_val))
    groups = {s.source.source_id: s.source.consensus_group or s.source.source_id for s in results}
    rd_sources = defaultdict(set)
    for rule, records in grouped.items():
        if rule.rule_type in {"HOST", "HOST-SUFFIX"}:
            _, registrable, _ = normalize_domain(rule.value)
            if registrable:
                for rec in records:
                    if rec.source != "domain_catalog_seed":
                        rd_sources[registrable].add(groups[rec.source])
    return grouped, dict(rd_sources)


def build_profiles(results, policy, *, selection_summary=None):
    grouped, rd_sources = _group_and_seed(results, policy)
    sources = _sources_map(results)
    public_web = _public_web_candidates(results, policy)
    rules, reasons, summary = _select(grouped, sources, policy, rd_sources, public_web)
    selected = set(rules)
    if len(selected) > policy["rule_limits"]["max"]:
        raise ValueError("Unified provider exceeds max")
    decisions = {}
    for rule, records in grouped.items():
        kept = rule in selected
        reason = "kept" if kept else reasons.get(rule, "not_selected")
        for record in records:
            record.decisions = dict.fromkeys(PROFILES, reason)
        decisions[rule] = ("kept", None) if kept else ("dropped", reason)
    if selection_summary is not None:
        selection_summary.update(dict.fromkeys(PROFILES, summary))
    return dict.fromkeys(PROFILES, rules), decisions
