"""
Write made-up login data so the training code can be run without the real logs.

    python scripts/make_sample_data.py data/sample

Scores on this data say nothing about real traffic.
"""

import csv
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path


def main(out_dir: str, normal: int = 2000, attackers: int = 60):
    rng = random.Random(42)
    start = datetime(2025, 1, 1)
    rows = []
    for i in range(normal + attackers):
        attacker = i >= normal
        ip = f'10.{i // 65536}.{i // 256 % 256}.{i % 256}'
        time = start + timedelta(seconds=rng.uniform(0, 86400))
        gap = rng.uniform(5, 600) if attacker else rng.uniform(60, 1800)  # mean seconds between tries
        for _ in range(rng.randint(3, 60) if attacker else rng.randint(1, 12)):
            success = int(rng.random() < (0.02 if attacker else 0.85))
            user = rng.choice(['root', 'admin', 'test', 'oracle']) if attacker else f'user{i}'
            rows.append((time, ip, user, success))
            time += timedelta(seconds=rng.expovariate(1 / gap))

    path = Path(out_dir)
    path.mkdir(parents=True, exist_ok=True)
    with open(path / 'login_attempts.csv', 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['timestamp', 'ip_address', 'username', 'success'])
        writer.writerows((t.isoformat(sep=' ', timespec='seconds'), *rest) for t, *rest in sorted(rows))
    print(f'Wrote {len(rows)} login attempts to {path}/login_attempts.csv')


if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else 'data/sample')
