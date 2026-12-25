#!/usr/bin/env bash
# Log in to the running honeypot once and check that the session reaches ClickHouse.
set -euo pipefail

query() {
  docker compose exec -T clickhouse clickhouse-client \
    --user collector --password "$CLICKHOUSE_PASSWORD" --query "$1"
}

for _ in $(seq 30); do
  sshpass -p test123 ssh -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -o ConnectTimeout=5 root@127.0.0.1 'uname -a' && break
  sleep 2
done

for _ in $(seq 20); do
  rows=$(query "SELECT count() FROM ssh_guard.sessions FINAL
                WHERE success = 1 AND command_count = 1
                  AND end_time IS NOT NULL AND duration_seconds IS NOT NULL")
  if [ "$rows" -ge 1 ]; then
    query "SELECT * FROM ssh_guard.sessions FINAL FORMAT Vertical"
    exit 0
  fi
  sleep 1
done
echo "No finished session with a login and a command was stored" >&2
exit 1
