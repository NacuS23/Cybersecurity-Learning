import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from triage import basename, load, normalize, summarize

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "sample" / "synthetic_4688.jsonl"


def event(parent="winword.exe", child="powershell.exe", stamp="2026-12-03T14:00:00+00:00"):
    return {"EventID": 4688, "ParentProcessName": parent,
            "NewProcessName": child, "TimeCreated": stamp}


class TestProcessCategories(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = load(SAMPLE)
        cls.summary = summarize(cls.records)

    def test_records(self):
        self.assertEqual(self.summary["events_analyzed"], 20)

    def test_category_counts(self):
        self.assertEqual(self.summary["category_counts"], {
            "office_to_scripting_review": 5,
            "shell_to_notepad_training": 3,
            "other_relationship": 10,
            "missing_process_information": 2,
        })

    def test_counts_sum_to_total(self):
        self.assertEqual(sum(self.summary["category_counts"].values()), 20)

    def test_windows_path_normalization(self):
        self.assertEqual(basename(r'C:\Program Files\Office\WINWORD.EXE'), "winword.exe")

    def test_quoted_path_normalization(self):
        self.assertEqual(basename(r'"C:\Windows\System32\CMD.EXE"'), "cmd.exe")

    def test_office_to_script(self):
        self.assertEqual(normalize(event(), 1)["category"], "office_to_scripting_review")

    def test_powershell_notepad(self):
        self.assertEqual(normalize(event("pwsh.exe", "notepad.exe"), 1)["category"], "shell_to_notepad_training")

    def test_explorer_to_powershell_is_other(self):
        self.assertEqual(normalize(event("explorer.exe", "powershell.exe"), 1)["category"], "other_relationship")

    def test_office_to_notepad_is_other(self):
        self.assertEqual(normalize(event("winword.exe", "notepad.exe"), 1)["category"], "other_relationship")

    def test_no_parent_is_missing(self):
        self.assertEqual(normalize(event("", "cmd.exe"), 1)["category"], "missing_process_information")

    def test_no_child_is_missing(self):
        self.assertEqual(normalize(event("cmd.exe", ""), 1)["category"], "missing_process_information")

    def test_reject_extra_sensitive_fields(self):
        record = event()
        record["CommandLine"] = "not permitted"
        with self.assertRaisesRegex(ValueError, "unexpected"):
            normalize(record, 1)

    def test_reject_wrong_event_id(self):
        record = event()
        record["EventID"] = 4624
        with self.assertRaisesRegex(ValueError, "4688"):
            normalize(record, 1)

    def test_reject_naive_timestamp(self):
        with self.assertRaisesRegex(ValueError, "timezone"):
            normalize(event(stamp="2026-12-03T14:00:00"), 1)

    def test_reject_invalid_timestamp(self):
        with self.assertRaisesRegex(ValueError, "invalid ISO"):
            normalize(event(stamp="invalid"), 1)

    def test_reject_bad_json(self):
        with tempfile.TemporaryDirectory() as temp:
            file = Path(temp) / "data.jsonl"
            file.write_text("not-json\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "invalid JSON"):
                load(file)

    def test_no_raw_identifiers_in_summary(self):
        # Fixture uses only invented values, but the output is category-only.
        s = json.dumps(self.summary)
        self.assertNotIn("winword.exe", s)
        self.assertNotIn("powershell.exe", s)
        self.assertNotIn("S-1-", s)

    def test_empty_sample(self):
        self.assertEqual(summarize([])["events_analyzed"], 0)


if __name__ == "__main__":
    unittest.main()
