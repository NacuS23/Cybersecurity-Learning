import json
import tempfile
import unittest
from pathlib import Path

from detect_process_chains import analyze, process_name, read_events, validate

DIR = Path(__file__).resolve().parent


class TestDetector(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events = read_events(DIR / 'synthetic_4688.jsonl')
        cls.report = analyze(cls.events)

    def test_sample_size(self):
        self.assertEqual(self.report['events_analyzed'], 13)

    def test_alert_count(self):
        self.assertEqual(self.report['flagged_events'], 5)

    def test_missing_parent_not_alerted(self):
        self.assertEqual(self.report['events_missing_parent_name'], 1)

    def test_distinct_pairs(self):
        self.assertEqual(self.report['unique_flagged_pairs'], 5)

    def test_script_names(self):
        self.assertEqual({f['child'] for f in self.report['findings']},
                         {'powershell.exe', 'pwsh.exe', 'cmd.exe', 'wscript.exe', 'mshta.exe'})

    def test_no_command_or_host_data_printed(self):
        blob = json.dumps(self.report)
        self.assertNotIn('CommandLine', blob)
        self.assertNotIn('UserSid', blob)

    def test_windows_path_portability(self):
        self.assertEqual(process_name(r'C:\Windows\System32\POWERSHELL.EXE'), 'powershell.exe')

    def test_quoted_paths(self):
        self.assertEqual(process_name(r'"C:\Office\WINWORD.EXE"'), 'winword.exe')

    def test_non_office_parent_is_not_flag(self):
        rows = [{'parent': 'explorer.exe', 'child': 'powershell.exe', 'timestamp': 'x'}]
        self.assertEqual(analyze(rows)['flagged_events'], 0)

    def test_office_with_benign_child_not_flag(self):
        rows = [{'parent': 'winword.exe', 'child': 'notepad.exe', 'timestamp': 'x'}]
        self.assertEqual(analyze(rows)['flagged_events'], 0)

    def test_rejects_unknown_fields(self):
        event = {'EventID': 4688, 'TimeCreated': '2026-11-28T12:00:00Z',
                 'NewProcessName': 'cmd.exe', 'CreatorProcessName': 'WINWORD.EXE',
                 'CommandLine': 'secret'}
        with self.assertRaisesRegex(ValueError, 'unexpected fields'):
            validate(event, 1)

    def test_rejects_wrong_event_id(self):
        event = {'EventID': 4624, 'TimeCreated': '2026-11-28T12:00:00Z',
                 'NewProcessName': 'cmd.exe', 'CreatorProcessName': 'winword.exe'}
        with self.assertRaisesRegex(ValueError, '4688'):
            validate(event, 1)

    def test_rejects_naive_datetime(self):
        event = {'EventID': 4688, 'TimeCreated': '2026-11-28T12:00:00',
                 'NewProcessName': 'cmd.exe', 'CreatorProcessName': 'winword.exe'}
        with self.assertRaisesRegex(ValueError, 'timezone'):
            validate(event, 1)

    def test_rejects_bad_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'bad.jsonl'
            path.write_text('{invalid\n')
            with self.assertRaisesRegex(ValueError, 'invalid JSON'):
                read_events(path)

    def test_empty(self):
        self.assertEqual(analyze([])['flagged_events'], 0)


if __name__ == '__main__':
    unittest.main()
