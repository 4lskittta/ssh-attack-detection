import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'collector'))
import main as collector_main  # noqa: E402


class TestCollector(unittest.TestCase):
    def setUp(self):
        with mock.patch.object(collector_main, 'Client'):
            self.collector = collector_main.LogCollector('missing.yaml')

    def session_rows(self):
        calls = self.collector.client.execute.call_args_list
        return [row for call in calls if 'sessions' in call.args[0] for row in call.args[1]]

    def test_session_that_ends_in_a_later_batch_gets_its_end_time(self):
        start, end = datetime(2025, 1, 1, 12, 0), datetime(2025, 1, 1, 12, 5)
        base = {'session_id': 's1', 'ip_address': '192.0.2.10'}
        self.collector.process_batch([{**base, 'type': 'session_start', 'timestamp': start}])
        self.collector.process_batch([{**base, 'type': 'command', 'timestamp': start,
                                       'username': 'root', 'command': 'ls', 'command_id': 'c'}])
        self.collector.process_batch([{**base, 'type': 'session_end', 'timestamp': end}])
        last = self.session_rows()[-1]
        self.assertEqual(last[2:4], (start, end))
        self.assertEqual(last[6:8], (300, 1))
        self.assertEqual(self.collector.open_sessions, {})

    def test_half_written_line_is_read_once_it_is_complete(self):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / 'cowrie.json'
            self.collector.log_file_path = str(log)
            log.write_text('{"a": 1}\n{"b": "é', encoding='utf-8')
            self.assertEqual(self.collector._read_new_lines(), ['{"a": 1}\n'])
            with open(log, 'a', encoding='utf-8') as f:
                f.write('"}\n')
            self.assertEqual(self.collector._read_new_lines(), ['{"b": "é"}\n'])


if __name__ == '__main__':
    unittest.main()
