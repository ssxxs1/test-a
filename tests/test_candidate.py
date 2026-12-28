import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import benchmark
from evaluate import FILES, evaluate
from rules.fetch import AccessStopped
from rules.models import Rule
from rules.pipeline import build_profiles
from test_rule_processor import POLICY, result


class CandidateTests(unittest.TestCase):
    def test_keyword_dedup_after_admission_only(self):
        keyword = Rule("HOST-KEYWORD", "advendor")
        host = Rule("HOST", "ads.advendor.example.com")
        suffix = Rule("HOST-SUFFIX", "tracker.advendor.example.com")
        dns = Rule("HOST", "dns.advendor.example.com")
        sources = [result("ads", "advertising", [keyword, host, suffix]),
                   result("dns", "dns_bypass", [dns])]
        policy = dict(POLICY, domain_evidence_catalog=[], keyword_root_patterns=["^advendor$"])
        profiles, decisions = build_profiles(sources, policy)
        self.assertEqual(set(profiles["clash_full"]), {keyword, dns})
        self.assertEqual(decisions[host][1], "covered_by_active_keyword")
        policy["domain_exclusions"] = ["advendor.org"]
        profiles, _ = build_profiles(sources, policy)
        self.assertEqual(set(profiles["clash_full"]), {host, suffix, dns})

    def test_exact_seed_cannot_upgrade_but_native_suffix_can_qualify(self):
        host = "ads.example.com"
        suffix = Rule("HOST-SUFFIX", host)
        policy = dict(POLICY, domain_evidence_catalog=[{"value": host, "match": "exact"}], ranks={})
        sources = [result("ads", "advertising", [suffix])]
        profiles, _ = build_profiles(sources, policy)
        self.assertEqual(set(profiles["clash_full"]), {Rule("HOST", host)})
        policy["ranks"] = {"example.com": 100}
        profiles, _ = build_profiles(sources, policy)
        self.assertEqual(set(profiles["clash_full"]), {suffix})

    def test_dns_combined_metrics_exclude_unlabelled(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in FILES:
                (Path(tmp) / name).write_text("HOST,ads.example.com\n")
            samples = io.StringIO("domain,expected,count,mosdns\n"
                                  "ads.example.com,block,1,1\nads.example.com,block,2,0\n"
                                  "other.example.com,block,4,1\nother.example.com,block,3,0\n"
                                  "other.example.com,block,20,\nwww.example.com,allow,2,1\n")
            for metrics in evaluate(Path(tmp), samples).values():
                self.assertEqual(metrics["additional"], 2)
                self.assertEqual(metrics["overlap"], 1)
                self.assertEqual(metrics["dns_hits"], 5)
                self.assertEqual(metrics["combined_hits_pct"], 70)
                self.assertEqual(metrics["missed_by_both"], 3)
                self.assertEqual(metrics["combined_false_positives"], 2)

    def test_reference_groups(self):
        data = {"trackers": {f"t{i}.net": {"prevalence": i, "default": "block",
                                           "categories": ["Advertising"]} for i in range(51)}}
        groups = benchmark.references(["||ad.example.com^", "||ad.example.net^", "||example.com^",
                                       "||ad.other.com^", "@@||allow.example.com^"], data,
                                      {"example.com": 1, "example.net": 200, "other.com": 2}, {"other.com"})
        self.assertEqual(groups["Top100"], {"ad.example.com"})
        self.assertEqual(groups["Top500"], {"ad.example.com", "ad.example.net"})
        self.assertEqual(len(groups["TDS20"]), 20)
        self.assertNotIn("t0.net", groups["TDS50"])

    def test_online_stop(self):
        with patch.object(sys, "argv", ["benchmark", "--online", "--directory", str(ROOT / "scripts")]), \
             patch.object(benchmark, "download", side_effect=AccessStopped("403")) as fetch:
            with self.assertRaises(AccessStopped):
                benchmark.main()
            fetch.assert_called_once_with(benchmark.ADGUARD)
