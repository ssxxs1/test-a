"""Compare public lists without feeding benchmark results into the build."""
import argparse
import hashlib
import io
import json
import re
from pathlib import Path
from urllib.parse import urlparse

from evaluate import FILES, matches, protected_domains, read_rules
from rules.fetch import fetch_source
from rules.models import SourceConfig
from rules.normalize import normalize_domain


ADGUARD = "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt"
TDS = "https://staticcdn.duckduckgo.com/trackerblocking/tds.json"


def download(url):
    source = SourceConfig("benchmark", url, "reference", "audit", False,
                          (urlparse(url).hostname,), 32_000_000, 0)
    return fetch_source(source, attempts=2)


def references(adguard, tds, ranks, dedicated):
    groups = {"Top100": set(), "Top500": set(), "TDS": set()}
    for line in adguard:
        match = re.fullmatch(r"\|\|([a-z0-9.-]+)\^", line.strip())
        if not match:
            continue
        host = match[1]
        # Skip unrelated sites before the more expensive PSL check.
        parts = host.split(".")
        if not any(".".join(parts[i:]) in ranks for i in range(1, len(parts) - 1)):
            continue
        _, root, error = normalize_domain(host)
        if error or host == root or root in dedicated:
            continue
        for limit in (100, 500):
            if ranks.get(root, 2001) <= limit:
                groups[f"Top{limit}"].add(host)
    for host, info in tds["trackers"].items():
        if info["default"] == "block" and "Advertising" in info.get("categories", []):
            groups["TDS"].add(host)
    if not all(groups.values()):
        raise ValueError("Incomplete reference lists")
    popular = sorted(groups["TDS"], key=lambda h: (-tds["trackers"][h]["prevalence"], h))
    for size in (20, 50):
        groups[f"TDS{size}"] = set(popular[:size])
    return groups


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("adguard", nargs="?", type=Path)
    parser.add_argument("tds", nargs="?", type=Path)
    parser.add_argument("--online", action="store_true", help="Read public references in memory")
    parser.add_argument("--compare", type=Path, help="Previous providers, using the same reference sets")
    parser.add_argument("--directory", type=Path, default=Path("preview-dist"))
    args = parser.parse_args()
    if (args.online and (args.adguard or args.tds)) or (not args.online and not (args.adguard and args.tds)):
        parser.error("Supply two offline files or --online")
    ranks, dedicated, protected = protected_domains(args.directory)
    adguard = download(ADGUARD) if args.online else args.adguard.read_bytes()
    if not adguard.startswith(b"!") or b"AdGuard DNS filter" not in adguard[:2048]:
        raise ValueError("Unexpected AdGuard reference")
    tds = download(TDS) if args.online else args.tds.read_bytes()
    groups = references(io.StringIO(adguard.decode("utf-8")), json.loads(tds), ranks, dedicated)
    groups.update(protected)
    print("## Public reference overlap (not request-level recall)")
    for source, data in (("AdGuard", adguard), ("TDS", tds)):
        print(f"- {source} SHA-256 `{hashlib.sha256(data).hexdigest()}`")
    unsafe = False
    for filename in FILES:
        rules = read_rules(args.directory / filename)
        previous = read_rules(args.compare / filename) if args.compare else None
        for name, hosts in groups.items():
            hits = {h for h in hosts if matches(rules, h)}
            delta = ""
            if previous:
                old = {h for h in hosts if matches(previous, h)}
                delta = f" (+{len(hits - old)}, -{len(old - hits)})"
            print(f"- {filename} {name}: {len(hits)}/{len(hosts)} ({len(hits) / len(hosts):.1%}){delta}")
            if name in protected and hits:
                unsafe = True
    if unsafe:
        raise SystemExit("Protected domains matched")


if __name__ == "__main__":
    main()
