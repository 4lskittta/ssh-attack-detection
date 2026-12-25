import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

import pandas as pd

from ml.features import FeatureExtractor
from ml.load import extract_features
from ml.train import fail2ban_ips

START = datetime(2025, 1, 1, 12, 0)


def logins(ip, gaps_in_seconds, success=0):
    time, rows = START, []
    for gap in gaps_in_seconds:
        time += timedelta(seconds=gap)
        rows.append({'timestamp': time, 'ip_address': ip, 'username': 'root', 'success': success})
    return rows


class TestFeatures(unittest.TestCase):
    def test_no_events(self):
        features = FeatureExtractor().extract_ip_features({})
        self.assertEqual((features['login_count'], features['failed_login_rate']), (0, 0.0))

    def test_busiest_minute(self):
        rows = logins('192.0.2.1', [0, 10, 10, 300])
        features = FeatureExtractor().extract_ip_features(
            {'login_attempts': rows, 'timestamps': [r['timestamp'] for r in rows]})
        self.assertEqual(features['max_logins_per_minute'], 3)


class TestLoading(unittest.TestCase):
    def load(self, df):
        with tempfile.TemporaryDirectory() as folder:
            df.to_csv(Path(folder) / 'login_attempts.csv', index=False)
            return extract_features(folder)

    def test_four_column_file_keeps_the_success_flag(self):
        rows = logins('192.0.2.1', [0, 5, 5]) + logins('192.0.2.1', [60], success=1)
        row = self.load(pd.DataFrame(rows)).iloc[0]
        self.assertEqual((row.failed_login_count, row.successful_login_count), (3, 1))
        self.assertEqual(row.max_password_length, 0)

    def test_missing_column_is_an_error(self):
        with self.assertRaisesRegex(ValueError, 'success'):
            self.load(pd.DataFrame(logins('192.0.2.1', [0])).drop(columns='success'))


class TestLabels(unittest.TestCase):
    def test_three_failures_in_one_window(self):
        df = pd.DataFrame(logins('192.0.2.1', [0, 5, 5])
                          + logins('192.0.2.2', [0, 900, 900])
                          + logins('192.0.2.3', [0, 5, 5], success=1))
        self.assertEqual(fail2ban_ips(df), {'192.0.2.1'})


if __name__ == '__main__':
    unittest.main()
