import json
import unittest

from collector.parser import CowrieLogParser


def line(event, **fields):
    return json.dumps({'eventid': f'cowrie.{event}', 'timestamp': '2025-01-01T12:00:00.123456Z',
                       'session': 'abc123', 'src_ip': '192.0.2.10', **fields})


class TestCowrieParser(unittest.TestCase):
    def setUp(self):
        self.parser = CowrieLogParser()

    def test_failed_and_successful_login(self):
        failed = self.parser.parse_line(line('login.failed', username='admin', password='x'))
        success = self.parser.parse_line(line('login.success', username='root', password='y'))
        self.assertEqual((failed['type'], failed['success']), ('login_attempt', 0))
        self.assertEqual((success['ip_address'], success['success']), ('192.0.2.10', 1))

    def test_command(self):
        event = self.parser.parse_line(line('command.input', input='uname -a'))
        self.assertEqual(event['command'], 'uname -a')

    def test_session_end_reads_duration_given_as_text(self):
        event = self.parser.parse_line(line('session.closed', duration='12.7'))
        self.assertEqual((event['type'], event['duration_seconds']), ('session_end', 12))

    def test_broken_and_unknown_lines_are_skipped(self):
        self.assertIsNone(self.parser.parse_line('{"eventid": "cowrie.log'))
        self.assertIsNone(self.parser.parse_line(line('client.version')))


if __name__ == '__main__':
    unittest.main()
