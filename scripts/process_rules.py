#!/usr/bin/env python3
"""Build auditable unified proxy rule providers."""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from rules.config import ConfigurationError, file_sha256, load_config
from rules.fetch import FetchError, fetch_source
from rules.guards import GuardError, needs_baseline_review, verify_baseline
from rules.parse import consolidate_source_records, parse_source
from rules.pipeline import build_profiles
from rules.rankings import load_snapshot, download_snapshot, rank_map, snapshot_hash
from rules.reporting import write_outputs
from rules.storage import StorageError, load_baseline, publish

PROCESSOR_VERSION = 11


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def processor_identity(root: Path) -> str:
    rules_dir = root / "scripts" / "rules"
    py_files = sorted([Path(__file__)] + list(rules_dir.glob("*.py")))
    combined = "".join(file_sha256(f) for f in py_files)
    return hashlib.sha256(combined.encode()).hexdigest()


def dependency_identity(root: Path) -> str:
    return file_sha256(root / "requirements.txt")


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output_dir", default="dist")
    parser.add_argument("--preview-only", action="store_true", help="Build a candidate without publishing it")
    parser.add_argument("--initialize-baseline", action="store_true", help="Replace the approved baseline after review")
    parser.add_argument("--approve-anomalous-publish", action="store_true")
    parser.add_argument("--approval-reason")
    parser.add_argument("--preview-manifest", type=Path, help="Reviewed preview manifest that must match this build")
    parser.add_argument("--publish-candidate", action="store_true", help="Apply production baseline checks while producing an artifact")
    parser.add_argument("--refresh-rankings", action="store_true", help="Fetch both public rankings as one snapshot")
    parser.add_argument("--force", action="store_true", help="Rebuild even when input identity is unchanged")
    return parser.parse_args(argv)


def _read_preview_identity(path: Path) -> dict:
    manifest = json.loads(path.read_text(encoding="utf-8"))
    return manifest["identity"]


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.initialize_baseline or args.approve_anomalous_publish:
        if not (args.preview_only and args.publish_candidate and args.preview_manifest):
            raise SystemExit("Approval requires --preview-only --publish-candidate --preview-manifest")
    if args.approve_anomalous_publish and not (args.approval_reason or "").strip():
        raise SystemExit("--approval-reason is required with --approve-anomalous-publish")
    if args.publish_candidate and not args.preview_only:
        raise SystemExit("--publish-candidate must be used with --preview-only")
    root = repo_root()
    requested_output = (root / args.output_dir).resolve() if not Path(args.output_dir).is_absolute() else Path(args.output_dir).resolve()
    if requested_output.parent != root.resolve():
        raise SystemExit("output_dir must be a direct child of the repository root")
    try:
        config = load_config(root)
        baseline = load_baseline(requested_output)
        approved = requested_output / "rankings.json"
        if args.preview_manifest:
            snapshot = load_snapshot(args.preview_manifest.with_name("rankings.json"))
        elif args.refresh_rankings:
            snapshot = download_snapshot()
        elif baseline and baseline["identity"].get("ranking_hash"):
            snapshot = load_snapshot(approved)
            if snapshot_hash(snapshot) != baseline["identity"]["ranking_hash"]:
                raise GuardError("Stored ranking snapshot differs from approved baseline")
        else:
            snapshot = load_snapshot(root / "scripts" / "rankings.json")
        config.policy["ranks"] = rank_map(snapshot, config.policy["platform_aliases"])
        config.policy["ranking_snapshot"] = snapshot
        with ThreadPoolExecutor(max_workers=len(config.sources)) as executor:
            content_by_source = dict(zip(config.sources, executor.map(fetch_source, config.sources)))
        results = [parse_source(source, content_by_source[source], config.policy) for source in config.sources]
        for result in results:
            if not result.parsed_rules:
                raise FetchError(f"{result.source.source_id}: no valid rules")
            if result.parsed_rules > result.source.max_rules:
                raise FetchError(f"{result.source.source_id}: parsed rule count exceeds max_rules")
            result.records = consolidate_source_records(result.records)
            if result.source.local_file and any(r.duplicate_count > 1 for r in result.records):
                raise FetchError(f"{result.source.source_id}: duplicate local entries")
            result.parsed_rules = sum(1 for record in result.records if record.rule)
        identity = {
            "policy_version": config.policy["policy_version"], "policy_hash": config.policy_hash,
            "sources_version": json.loads((root / "scripts" / "sources.json").read_text(encoding="utf-8"))["sources_version"], "sources_hash": config.sources_hash,
            "processor_version": PROCESSOR_VERSION, "processor_hash": processor_identity(root),
            "dependency_identity": dependency_identity(root),
            "ranking_hash": snapshot_hash(snapshot),
            "source_canonical_hashes": {result.source.source_id: result.canonical_events_hash for result in results},
            "source_raw_hashes": {result.source.source_id: result.raw_content_hash for result in results},
        }
        if args.preview_manifest:
            if args.publish_candidate and needs_baseline_review(identity, baseline):
                args.initialize_baseline = True
            if _read_preview_identity(args.preview_manifest) != identity:
                raise GuardError("Current complete build identity differs from the reviewed preview")
        if baseline and baseline.get("identity") == identity and not args.force and not args.preview_only and not args.initialize_baseline:
            print("Skipping: all build inputs match the published baseline.")
            return 0
        summary = {}
        profiles, _ = build_profiles(results, config.policy, selection_summary=summary)
        approval = {"reason": "Reviewed exception approved"} if args.approve_anomalous_publish else None
        stage_parent = Path(tempfile.mkdtemp(prefix="rules-build-", dir=root))
        staging = stage_parent / "dist"
        try:
            current = write_outputs(staging, profiles, results, config.policy, identity, baseline, approval, summary)
            warnings = []
            if args.preview_manifest:
                reviewed = json.loads(args.preview_manifest.read_text(encoding="utf-8"))["files"]
                for name in ("Clash_Unified.yaml", "QX_Universal.list", "QX_Compact.list", "rankings.json"):
                    if file_sha256(staging / name) != reviewed.get(name):
                        raise GuardError(f"{name} differs from reviewed preview")
            if args.publish_candidate or not args.preview_only:
                warnings = verify_baseline(current, baseline, config.policy, args.approve_anomalous_publish, args.initialize_baseline)
            if warnings:
                print("Approved guard warnings: " + "; ".join(warnings), file=sys.stderr)
            if args.preview_only:
                target = root / "preview-dist"
                publish(staging, target)
                print("Preview saved to preview-dist/")
                return 0
            publish(staging, requested_output, allow_unmanaged=args.initialize_baseline)
            print(f"Published {requested_output.name}/")
            return 0
        finally:
            shutil.rmtree(stage_parent, ignore_errors=True)
    except (ConfigurationError, FetchError, GuardError, StorageError, OSError, ValueError, KeyError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
