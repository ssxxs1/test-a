import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from rules import rankings
from rules.config import load_config
from rules.models import Rule
from rules.parse import parse_source
from rules.pipeline import build_profiles, evidence_score


class RankingTests(unittest.TestCase):
    def test_snapshot_integrity(self):
        snapshot = rankings.load_snapshot(ROOT / "scripts/rankings.json")
        for bad in ({"date": "9999-01-01"}, {"chinaz": ["a.com"] * 500},
                    {"tranco": snapshot["tranco"][:-1]}):
            with self.assertRaises(ValueError):
                rankings.validate({**snapshot, **bad})
        with self.assertRaises(ValueError):
            rankings.tranco_rows(b"not a zip")
        with self.assertRaises(ValueError):
            rankings.china_rows(b"empty", 1)

    def test_stop_without_alternate(self):
        with patch.object(rankings, "tranco_rows", return_value=[]), patch.object(
            rankings, "_download", side_effect=[b"zip", b"captcha"]
        ) as fetch:
            with self.assertRaises(rankings.AccessStopped):
                rankings.download_snapshot()
            self.assertEqual(fetch.call_count, 2)

    def test_alias_requires_ranked_owner_and_does_not_chain(self):
        ranks = rankings.rank_map({"tranco": ["b.com", "www.a.com"], "chinaz": ["a.com"]},
                                  {"a.com": ["c.net"], "c.net": ["d.net"]})
        self.assertEqual(ranks, {"a.com": 1, "b.com": 1, "c.net": 1})

    def test_score_boundaries(self):
        self.assertEqual([evidence_score(rank, 2, ad=True) for rank in (100, 101, 500, 501, 2000, None)],
                         [80, 70, 70, 60, 60, 50])
        self.assertEqual(evidence_score(None, 1, tracking=True, frozen=True), 5)
        self.assertEqual(evidence_score(None, 3, sdk=True), 75)

    def test_rank_alone_and_sensitive_services_are_insufficient(self):
        config = load_config(ROOT)
        policy = dict(config.policy, ranks={"example.com": 1}, domain_evidence_catalog=[])
        source = next(s for s in config.sources if s.source_id == "anti_ad")
        data = b"#TOTAL_LINES=4\nexample.com\nwww.example.com\nads.login.example.com\nads.example.com\n"
        with self.assertRaises(ValueError):
            parse_source(source, data.replace(b"=4", b"=5"), policy)
        profiles, _ = build_profiles([parse_source(source, data, policy)], policy)
        for rules in profiles.values():
            self.assertEqual(set(rules), {Rule("HOST", "ads.example.com")})
