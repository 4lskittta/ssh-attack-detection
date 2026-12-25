"""
Load login attempts, commands and sessions from CSV files.

Files must have a header row, and columns are matched by name. An earlier version
matched them by position, so a file with fewer columns loaded without an error and
put the success flag into the password column.
"""

from collections import defaultdict
from pathlib import Path

import pandas as pd

from ml.features import FeatureExtractor

LOGIN_COLUMNS = ['timestamp', 'ip_address', 'username', 'success']
COMMAND_COLUMNS = ['timestamp', 'ip_address', 'command']
SESSION_COLUMNS = ['ip_address', 'duration_seconds']


def read_table(path: Path, required: list, dates: tuple = ()) -> pd.DataFrame:
    """Read a CSV and fail if a required column is missing."""
    df = pd.read_csv(path, low_memory=False)
    missing = [c for c in required if c not in df.columns]
    if missing:
        raise ValueError(f"{path} is missing columns: {', '.join(missing)}")
    for column in dates:
        df[column] = pd.to_datetime(df[column])
    return df


def read_logins(data_dir) -> pd.DataFrame:
    logins = read_table(Path(data_dir) / 'login_attempts.csv', LOGIN_COLUMNS, ('timestamp',))
    values = set(logins['success'].unique())
    if not values <= {0, 1}:
        raise ValueError(f"success must be 0 or 1, found {sorted(values, key=str)[:5]}")
    return logins


def extract_features(data_dir) -> pd.DataFrame:
    """Return one row of features per IP address. Commands and sessions are optional."""
    data_dir = Path(data_dir)
    per_ip = defaultdict(lambda: {'login_attempts': [], 'commands': [], 'sessions': [],
                                  'timestamps': []})

    def add(df, key, with_time):
        for row in df.to_dict('records'):
            per_ip[row['ip_address']][key].append(row)
            if with_time:
                per_ip[row['ip_address']]['timestamps'].append(row['timestamp'])

    add(read_logins(data_dir), 'login_attempts', True)
    if (data_dir / 'commands.csv').exists():
        add(read_table(data_dir / 'commands.csv', COMMAND_COLUMNS, ('timestamp',)), 'commands', True)
    if (data_dir / 'sessions.csv').exists():
        add(read_table(data_dir / 'sessions.csv', SESSION_COLUMNS), 'sessions', False)

    extractor = FeatureExtractor()
    return pd.DataFrame([{'ip_address': ip, **extractor.extract_ip_features(data)}
                         for ip, data in per_ip.items()])
