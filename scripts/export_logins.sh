#!/usr/bin/env bash
# Export login attempts, with a header row, to <directory>/login_attempts.csv
set -euo pipefail

mkdir -p "$1"
docker compose exec -T clickhouse sh -c 'clickhouse-client \
  --user collector --password "$CLICKHOUSE_PASSWORD" \
  --query "SELECT * FROM ssh_guard.login_attempts FORMAT CSVWithNames"' > "$1/login_attempts.csv"
