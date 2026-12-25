"""
Main collector service for processing Cowrie honeypot logs.
Reads JSON logs, parses them, and stores in ClickHouse database.
"""

import os
import time
from typing import List, Dict, Any

import yaml
from clickhouse_driver import Client

from parser import CowrieLogParser


class LogCollector:
    """Collect and process Cowrie honeypot logs."""

    def __init__(self, config_path: str = '/app/config.yaml'):
        """Initialize collector with configuration."""
        self.config = self._load_config(config_path)
        self.parser = CowrieLogParser()
        self.client = self._init_clickhouse_client()
        self.log_file_path = self.config.get('log_file_path', '/cowrie_logs/cowrie.json')
        self.batch_size = self.config.get('batch_size', 100)
        self.poll_interval = self.config.get('poll_interval', 1.0)
        self.last_position = 0
        self.open_sessions = {}

    def _load_config(self, config_path: str) -> Dict[str, Any]:
        """Load configuration from YAML file."""
        try:
            with open(config_path, 'r') as f:
                return yaml.safe_load(f) or {}
        except FileNotFoundError:
            print(f"Config file not found: {config_path}, using defaults")
            return {}

    def _init_clickhouse_client(self) -> Client:
        """Initialize ClickHouse client connection."""
        host = os.getenv('CLICKHOUSE_HOST', self.config.get('clickhouse_host', 'localhost'))
        port = int(os.getenv('CLICKHOUSE_PORT', self.config.get('clickhouse_port', 9000)))
        database = os.getenv('CLICKHOUSE_DB', self.config.get('clickhouse_db', 'ssh_guard'))
        user = os.getenv('CLICKHOUSE_USER', self.config.get('clickhouse_user', 'default'))
        password = os.getenv('CLICKHOUSE_PASSWORD', self.config.get('clickhouse_password', ''))

        return Client(
            host=host,
            port=port,
            database=database,
            user=user,
            password=password
        )

    def _read_new_lines(self) -> List[str]:
        """Read new lines from log file since last position."""
        try:
            with open(self.log_file_path, 'r', encoding='utf-8') as f:
                # Seek to last position
                f.seek(self.last_position)
                lines = f.readlines()
                self.last_position = f.tell()
                # Cowrie may still be writing the last line: leave it for next time
                if lines and not lines[-1].endswith('\n'):
                    self.last_position -= len(lines.pop().encode('utf-8'))
                return lines
        except FileNotFoundError:
            print(f"Log file not found: {self.log_file_path}")
            return []
        except Exception as e:
            print(f"Error reading log file: {e}")
            return []

    def _insert_login_attempts(self, login_attempts: List[Dict[str, Any]]):
        """Insert login attempts into ClickHouse."""
        if not login_attempts:
            return

        data = []
        for attempt in login_attempts:
            data.append((
                attempt['timestamp'],
                attempt['ip_address'],
                attempt['username'],
                attempt['password'],
                attempt['success'],
                attempt['session_id'],
                attempt['event_id']
            ))

        try:
            self.client.execute(
                'INSERT INTO login_attempts VALUES',
                data
            )
            print(f"Inserted {len(login_attempts)} login attempts")
        except Exception as e:
            print(f"Error inserting login attempts: {e}")

    def _insert_commands(self, commands: List[Dict[str, Any]]):
        """Insert commands into ClickHouse."""
        if not commands:
            return

        data = []
        for cmd in commands:
            data.append((
                cmd['timestamp'],
                cmd['session_id'],
                cmd['ip_address'],
                cmd['username'],
                cmd['command'],
                cmd['command_id']
            ))

        try:
            self.client.execute(
                'INSERT INTO commands VALUES',
                data
            )
            print(f"Inserted {len(commands)} commands")
        except Exception as e:
            print(f"Error inserting commands: {e}")

    def _insert_ip_activity(self, events: List[Dict[str, Any]]):
        """Insert IP activity events for low-and-slow detection."""
        if not events:
            return

        data = []
        for event in events:
            event_type = event.get('type', '')
            if event_type in ['login_attempt', 'command', 'session_start', 'session_end']:
                data.append((
                    event['timestamp'],
                    event['ip_address'],
                    event_type,
                    event.get('session_id'),
                    event.get('username'),
                    event.get('command'),
                    event.get('success')
                ))

        if data:
            try:
                self.client.execute(
                    'INSERT INTO ip_activity VALUES',
                    data
                )
                print(f"Inserted {len(data)} IP activity events")
            except Exception as e:
                print(f"Error inserting IP activity: {e}")

    def _update_sessions(self, session_events: List[Dict[str, Any]]):
        """
        Write the current state of every session touched by this batch.

        Open sessions are kept in self.open_sessions because a session usually
        starts and ends in different batches. The table is a ReplacingMergeTree,
        so a later row for the same session replaces the earlier one.
        """
        touched = {}
        for event in session_events:
            session_id = event.get('session_id')
            if not session_id:
                continue

            session = self.open_sessions.get(session_id)
            if session is None:
                if event['type'] != 'session_start':
                    continue  # started before the collector did
                session = {
                    'session_id': session_id,
                    'ip_address': event['ip_address'],
                    'start_time': event['timestamp'],
                    'end_time': None,
                    'username': None,
                    'success': 0,
                    'duration_seconds': None,
                    'command_count': 0,
                    'protocol': event.get('protocol', 'ssh'),
                }
                self.open_sessions[session_id] = session
            touched[session_id] = session

            if event['type'] == 'session_end':
                session['end_time'] = event['timestamp']
                duration = event.get('duration_seconds')
                if duration is None:  # not every Cowrie version logs it
                    duration = int((session['end_time'] - session['start_time']).total_seconds())
                session['duration_seconds'] = duration
                del self.open_sessions[session_id]
            elif event['type'] == 'login_attempt' and event.get('success') == 1:
                session['username'] = event.get('username')
                session['success'] = 1
            elif event['type'] == 'command':
                session['command_count'] += 1

        if touched:
            columns = ('session_id', 'ip_address', 'start_time', 'end_time', 'username',
                       'success', 'duration_seconds', 'command_count', 'protocol')
            try:
                self.client.execute(
                    'INSERT INTO sessions VALUES',
                    [tuple(session[c] for c in columns) for session in touched.values()]
                )
                print(f"Updated {len(touched)} sessions")
            except Exception as e:
                print(f"Error updating sessions: {e}")

    def process_batch(self, events: List[Dict[str, Any]]):
        """Process a batch of parsed events."""
        login_attempts = [e for e in events if e.get('type') == 'login_attempt']
        commands = [e for e in events if e.get('type') == 'command']
        session_events = [e for e in events if e.get('type') in ['session_start', 'session_end', 'login_attempt', 'command']]

        self._insert_login_attempts(login_attempts)
        self._insert_commands(commands)
        self._insert_ip_activity(events)
        self._update_sessions(session_events)

    def run(self):
        """Main collector loop."""
        print("Starting log collector...")
        print(f"Monitoring log file: {self.log_file_path}")

        batch = []

        while True:
            try:
                # Read new lines
                lines = self._read_new_lines()

                # Parse lines
                for line in lines:
                    if not line.strip():
                        continue

                    event = self.parser.parse_line(line)
                    if event:
                        batch.append(event)

                    # Process batch when it reaches batch_size
                    if len(batch) >= self.batch_size:
                        self.process_batch(batch)
                        batch = []

                # Process remaining events in batch
                if batch:
                    self.process_batch(batch)
                    batch = []

                # Sleep before next poll
                time.sleep(self.poll_interval)

            except KeyboardInterrupt:
                print("Stopping collector...")
                # Process any remaining batch
                if batch:
                    self.process_batch(batch)
                break
            except Exception as e:
                print(f"Error in collector loop: {e}")
                time.sleep(self.poll_interval)


if __name__ == '__main__':
    collector = LogCollector()
    collector.run()
