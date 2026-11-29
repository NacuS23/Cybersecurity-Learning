"""Unit tests are ONLY for fictional aggregate snapshots; no live Windows access."""
import json
import tempfile
import unittest
from pathlib import Path

from triage import read_snapshot, summarize

ROOT = Path(__file__).resolve().parents[1]


class TestTriage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.baseline = read_snapshot(ROOT / "snapshots/baseline.json")
        cls.current = read_snapshot(ROOT / "snapshots/current.json")
        cls.report = summarize(cls.baseline, cls.current)

    def test_totals_equal(self):
        self.assertEqual(self.report["baseline_total_matched_events"], 12)
        self.assertEqual(self.report["current_total_matched_events"], 12)

    def test_two_groups_need_review(self):
        self.assertEqual(self.report["number_of_review_groups"], 2)

    def test_other_interactive_requires_context(self):
        items = self.report["groups_for_contextual_review"]
        record = next(x for x in items if x["logon_type"] == 2)
        self.assertEqual(record["category"], "OTHER / UNCLASSIFIED")
        self.assertIn("IDENTITY_CONTEXT_NEEDED", record["review_reasons"])

    def test_remote_interactive_requires_context(self):
        record = next(x for x in self.report["groups_for_contextual_review"] if x["logon_type"] == 10)
        self.assertIn("REMOTE_INTERACTIVE_PRIVILEGED_LOGON", record["review_reasons"])

    def test_report_does_not_claim_compromise(self):
        self.assertNotIn("COMPROMISED", json.dumps(self.report))
        for group in self.report["groups_for_contextual_review"]:
            self.assertEqual(group["verdict"], "INVESTIGATE_CONTEXT_NOT_CONFIRMED_ATTACK")

    def test_built_in_service_is_not_flagged_when_already_present(self):
        self.assertFalse(any(x["category"] == "SYSTEM" for x in self.report["groups_for_contextual_review"]))

    def test_reduced_counts_not_a_finding_on_own(self):
        groups = self.report["changed_groups"]
        self.assertEqual([g["change"] for g in groups if g["category"] == "SYSTEM"], [-1])
        self.assertFalse(any(g["category"] == "SYSTEM" for g in self.report["groups_for_contextual_review"]))

    def test_missing_sid_requires_review(self):
        updated = self.current + [{"category":"MISSING SID","logon_type":5,"matched_events":1}]
        report = summarize(self.baseline, updated)
        self.assertEqual(report["number_of_review_groups"], 3)

    def test_existing_other_category_still_requires_review(self):
        report = summarize(self.current, self.current)
        self.assertEqual(report["number_of_review_groups"], 2)
        self.assertEqual(report["changed_groups"], [])

    def test_empty_files(self):
        self.assertEqual(summarize([], [])["number_of_review_groups"], 0)

    def test_rejects_extra_sensitive_field(self):
        self.assert_bad([{"category":"SYSTEM","logon_type":5,"matched_events":1,"SubjectUserSid":"S-1-5-18"}])

    def test_rejects_invalid_or_negative_counts(self):
        self.assert_bad([{"category":"SYSTEM","logon_type":5,"matched_events":-1}])
        self.assert_bad([{"category":"SYSTEM","logon_type":5,"matched_events":True}])

    def test_rejects_duplicate_pair(self):
        self.assert_bad([{"category":"SYSTEM","logon_type":5,"matched_events":1},
                         {"category":"SYSTEM","logon_type":5,"matched_events":2}])

    def test_rejects_unknown_category_and_type(self):
        self.assert_bad([{"category":"alice@example.com","logon_type":5,"matched_events":1}])
        self.assert_bad([{"category":"SYSTEM","logon_type":99,"matched_events":1}])

    def assert_bad(self, rows):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "input.json"
            file.write_text(json.dumps(rows), encoding="utf-8")
            with self.assertRaises(ValueError):
                read_snapshot(file)


if __name__ == "__main__":
    unittest.main()
