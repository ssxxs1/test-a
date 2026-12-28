import copy
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import check_sources
import process_rules as cli
from evaluate import FILES, evaluate
from rules.fetch import AccessStopped, FetchError, fetch_source
from rules.guards import GuardError, verify_baseline
from rules.models import Rule
from rules.parse import parse_source
from rules.pipeline import build_profiles
from rules.storage import publish

CFG = cli.load_config(ROOT)
POLICY = CFG.policy
SOURCES = {s.source_id: s for s in CFG.sources}


class Sources(unittest.TestCase):
    def test_frozen(self):
        with patch("rules.fetch.requests.get") as get:
            for name in ("privacy", "adlite"):
                self.assertTrue(fetch_source(SOURCES[name]))
                with self.assertRaises(FetchError):
                    fetch_source(replace(SOURCES[name], frozen_sha256="0"*64))
            get.assert_not_called()

    def test_local_dns(self):
        source = SOURCES["BlockDNS"]
        with patch("rules.fetch.requests.get") as get:
            data = fetch_source(source)
            get.assert_not_called()
        parsed = parse_source(source, data, POLICY)
        self.assertFalse(parsed.rejection_counts)
        self.assertGreater(parsed.parsed_rules, 0)
        self.assertEqual(parsed.parsed_rules, len({r.rule for r in parsed.records}))
        with self.assertRaises(ValueError):
            parse_source(source, b"DOMAIN,ads.example.com,unexpected", POLICY)

    def test_mixed_service_subset(self):
        data = b"HOST-SUFFIX,adjust.com\nHOST-SUFFIX,branch.io\nHOST-KEYWORD,appsflyer\nHOST-SUFFIX,tracking.intl.miui.com"
        src = parse_source(SOURCES["privacy"], data, POLICY)
        profiles, _ = build_profiles([src], POLICY)
        for rules in profiles.values():
            self.assertIn(Rule("HOST", "analytics.adjust.com"), rules)
            self.assertIn(Rule("HOST", "email-sailthru.branch.io"), rules)
            self.assertIn(Rule("HOST-SUFFIX", "tracking.intl.miui.com"), rules)
            for record in src.records[:3]:
                self.assertNotIn(record.rule, rules)

    def test_public_web_scope(self):
        src = parse_source(SOURCES["adlite"], b"HOST,ads.example.com\nHOST,tracker.example.com\nHOST,mail.example.com\nHOST,ads.other.org", POLICY)
        profiles, _ = build_profiles([src], POLICY)
        for name, rules in profiles.items():
            self.assertIn(src.records[0].rule, rules)
            self.assertNotIn(src.records[2].rule, rules)
            self.assertNotIn(src.records[3].rule, rules)

    def test_access_stop(self):
        for code in (403, 429):
            with patch("rules.fetch.requests.get") as get:
                get.return_value.__enter__.return_value.status_code = code
                with self.assertRaises(AccessStopped):
                    fetch_source(SOURCES["meta_ads"])
                get.assert_called_once()

    def test_meta(self):
        source = SOURCES["meta_ads"]
        result = parse_source(source, b"payload:\n - +.ads.qq.com\n - ads.baidu.com", POLICY)
        self.assertEqual([r.rule.rule_type for r in result.records], ["HOST-SUFFIX", "HOST"])
        with self.assertRaises(ValueError):
            parse_source(source, b"payload:\n - *.foo.com", POLICY)

    def test_parent_and_common_scope(self):
        dns = parse_source(SOURCES["BlockDNS"], b"DOMAIN-SUFFIX,alipay.com", POLICY)
        meta = parse_source(SOURCES["meta_ads"], b"payload:\n - +.ads.qq.com\n - +.qq.com\n - +.ads.unlisted.com\n - +.api.amplitude.com", POLICY)
        profiles, decisions = build_profiles([dns, meta], POLICY)
        for rules in profiles.values():
            self.assertNotIn(dns.records[0].rule, rules)
            self.assertIn(meta.records[0].rule, rules)
            self.assertNotIn(meta.records[1].rule, rules)
            self.assertNotIn(meta.records[2].rule, rules)
            self.assertNotIn(meta.records[3].rule, rules)
        self.assertIn(Rule("HOST-SUFFIX", "amplitude.com"), profiles["clash_full"])

    def test_consensus_groups(self):
        results = [parse_source(SOURCES[k], b"HOST,ads.qq.com", POLICY) for k in ("privacy", "adlite")]
        build_profiles(results, POLICY)
        self.assertEqual(results[0].records[0].consensus_sources, ["blackmatrix7"])

    def test_radar_stale_and_error(self):
        from datetime import datetime, timezone
        with patch.object(check_sources, "load_config", return_value=replace(CFG, sources=(SOURCES["meta_ads"],))), \
             patch.object(check_sources, "fetch_source", return_value=b"payload:\n - ads.example.com") as fetch, \
             patch.object(check_sources, "unchanged_since", return_value=None), \
             patch.object(check_sources, "changed_at", return_value=datetime(2000, 1, 1, tzinfo=timezone.utc)), \
             patch("builtins.print"):
            self.assertEqual(check_sources.main(), 1)
            fetch.side_effect = AccessStopped("HTTP 429")
            self.assertEqual(check_sources.main(), 2)


class Release(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.stage = self.root / "preview-dist"

    def test_approval_requires_review(self):
        for arg in ("--initialize-baseline", "--approve-anomalous-publish"):
            with self.assertRaises(SystemExit):
                cli.main(["--preview-only", "--publish-candidate", arg, "--approval-reason", "test"])

    def test_dns_change_needs_review(self):
        previous = {"identity": {"source_canonical_hashes": {"BlockDNS": "a", "meta_ads": "x"}}}
        self.assertFalse(cli.needs_baseline_review({"source_canonical_hashes": {"BlockDNS": "a", "meta_ads": "y"}}, previous))
        self.assertTrue(cli.needs_baseline_review({"source_canonical_hashes": {"BlockDNS": "b"}}, previous))

    def test_guards(self):
        old = dict(identity={}, outputs={"clash_full": {"TOTAL": 110}}, safety_rejections={"a": 2},
                   source_summary={"dns": dict(parsed_rules=64, rejections={}, candidate_lines=64)})
        current = copy.deepcopy(old)
        current["source_summary"]["dns"]["parsed_rules"] = 1
        current["safety_rejections"]["a"] = 8
        with self.assertRaises(GuardError):
            verify_baseline(current, old, POLICY, False, False)
        self.assertEqual(len(verify_baseline(current, old, POLICY, True, False)), 2)
        current["source_summary"]["dns"]["parsed_rules"] = 0
        with self.assertRaises(GuardError):
            verify_baseline(current, old, POLICY, True, True)

    def test_cli(self):
        (self.root / "scripts").mkdir()
        for name in ("requirements.txt", "scripts/sources.json", "scripts/rule_policy.json", "scripts/rankings.json"):
            shutil.copy(ROOT / name, self.root / name)
        def sample(source):
            if source.format == "domains":
                return b"#TOTAL_LINES=1\nads.qq.com"
            if source.format == "mihomo-domain":
                return b"payload:\n - +.ads.qq.com"
            return b"DOMAIN-SUFFIX,example.co.uk" if source.role == "dns_bypass" else b"HOST,ads.qq.com"
        with patch.object(cli, "repo_root", return_value=self.root), patch.object(cli, "fetch_source", side_effect=sample), \
             patch("sys.stderr", new_callable=io.StringIO), patch("builtins.print"):
            self.assertEqual(cli.main([]), 1)
            self.assertFalse((self.root / "dist").exists())
            self.assertEqual(cli.main(["--preview-only"]), 0)
            data = json.loads((self.stage / "rule_baseline.json").read_text())
            self.assertIn("example.co.uk", data["root_suffixes"])
            self.assertEqual({f.name for f in self.stage.glob("*.list")}, {"QX_Universal.list"})
            manifest_files = json.loads((self.stage / "manifest.json").read_text())["files"]
            self.assertEqual({f for f in manifest_files if f.endswith((".yaml", ".list"))}, set(FILES))
            self.assertEqual(set(data["outputs"]), {"clash_full", "qx_universal"})
            manifest = self.stage / "manifest.json"
            args = ["--preview-only", "--publish-candidate", "--preview-manifest", str(manifest)]
            self.assertEqual(cli.main(args), 0)
            bad = json.loads(manifest.read_text())
            bad["files"][FILES[0]] = "changed"
            manifest.write_text(json.dumps(bad))
            self.assertEqual(cli.main(args), 1)
            stats = evaluate(self.stage, io.StringIO("domain,expected,count,mosdns\nads.qq.com,block,2,0\nwww.qq.com,allow,1,0\n"))
            self.assertTrue(all(s["additional"] == 2 and s["false_positives"] == 0 for s in stats.values()))

    def test_retired_subscription_is_removed_on_directory_swap(self):
        target = self.root / "dist"
        for directory, names in ((target, [*FILES, "legacy.list"]), (self.stage, list(FILES))):
            directory.mkdir()
            for name in names:
                (directory / name).write_text("fixture")
            (directory / "manifest.json").write_text(json.dumps({"managed_files": [*names, "manifest.json"]}))
        publish(self.stage, target)
        self.assertEqual({p.name for p in target.iterdir()}, {*FILES, "manifest.json"})

    def test_restore(self):
        target = self.root / "dist"
        for path in (target, self.stage):
            path.mkdir()
            (path / "manifest.json").write_text('{"managed_files":["manifest.json","item"]}')
            (path / "item").write_text(path.name)
        move = os.replace
        def fail_new(src, dest):
            if src == self.stage:
                raise OSError("fixture")
            move(src, dest)
        with patch("rules.storage.os.replace", side_effect=fail_new), self.assertRaises(OSError):
            publish(self.stage, target)
        self.assertEqual((target / "item").read_text(), "dist")
