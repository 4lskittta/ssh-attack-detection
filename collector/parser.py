"""
Parser for Cowrie JSON logs.
Extracts structured data from Cowrie honeypot logs.
"""

import json
from datetime import datetime
from typing import Any, Dict, Optional


class CowrieLogParser:
    """Parse Cowrie honeypot JSON logs into structured data."""

    def __init__(self):
        self.session_cache = {}  # Track active sessions

    def parse_line(self, line: str) -> Optional[Dict[str, Any]]:
        """
        Parse a single line from Cowrie JSON log.

        Returns:
            Dict with parsed event data, or None if line is invalid
        """
        try:
            data = json.loads(line.strip())
            event_type = data.get('eventid')

            if event_type == 'cowrie.login.success' or event_type == 'cowrie.login.failed':
                return self._parse_login(data)
            elif event_type == 'cowrie.command.input':
                return self._parse_command(data)
            elif event_type == 'cowrie.session.connect':
                return self._parse_session_connect(data)
            elif event_type == 'cowrie.session.closed':
                return self._parse_session_closed(data)
            else:
                # Other event types can be handled here
                return None

        except json.JSONDecodeError:
            return None
        except Exception as e:
            print(f"Error parsing line: {e}")
            return None

    def _parse_login(self, data: Dict) -> Dict[str, Any]:
        """Parse login attempt events."""
        timestamp = self._parse_timestamp(data.get('timestamp'))
        session_id = data.get('session')
        ip_address = data.get('src_ip', '')
        username = data.get('username', '')
        password = data.get('password', '')
        success = 1 if data.get('eventid') == 'cowrie.login.success' else 0

        return {
            'type': 'login_attempt',
            'timestamp': timestamp,
            'ip_address': ip_address,
            'username': username,
            'password': password,
            'success': success,
            'session_id': session_id,
            'event_id': data.get('eventid', ''),
            'raw_data': data
        }

    def _parse_command(self, data: Dict) -> Dict[str, Any]:
        """Parse command input events."""
        timestamp = self._parse_timestamp(data.get('timestamp'))
        session_id = data.get('session')
        ip_address = data.get('src_ip', '')
        username = data.get('username', '')
        command = data.get('input', '')

        return {
            'type': 'command',
            'timestamp': timestamp,
            'session_id': session_id,
            'ip_address': ip_address,
            'username': username,
            'command': command,
            'command_id': data.get('eventid', ''),
            'raw_data': data
        }

    def _parse_session_connect(self, data: Dict) -> Dict[str, Any]:
        """Parse session connection events."""
        timestamp = self._parse_timestamp(data.get('timestamp'))
        session_id = data.get('session')
        ip_address = data.get('src_ip', '')
        protocol = data.get('protocol', 'ssh')

        # Cache session info
        self.session_cache[session_id] = {
            'start_time': timestamp,
            'ip_address': ip_address,
            'protocol': protocol,
            'command_count': 0
        }

        return {
            'type': 'session_start',
            'timestamp': timestamp,
            'session_id': session_id,
            'ip_address': ip_address,
            'protocol': protocol,
            'raw_data': data
        }

    def _parse_session_closed(self, data: Dict) -> Dict[str, Any]:
        """Parse session closed events."""
        timestamp = self._parse_timestamp(data.get('timestamp'))
        session_id = data.get('session')
        duration = data.get('duration', 0)

        session_info = self.session_cache.get(session_id, {})
        ip_address = session_info.get('ip_address', data.get('src_ip', ''))

        # Remove from cache
        if session_id in self.session_cache:
            del self.session_cache[session_id]

        return {
            'type': 'session_end',
            'timestamp': timestamp,
            'session_id': session_id,
            'ip_address': ip_address,
            'duration_seconds': int(float(duration)) if duration else None,
            'raw_data': data
        }

    def _parse_timestamp(self, timestamp_str: Optional[str]) -> datetime:
        """Parse Cowrie timestamp string to datetime object."""
        if not timestamp_str:
            return datetime.utcnow()

        try:
            # Cowrie timestamps are typically ISO format
            # Handle both with and without timezone
            if 'T' in timestamp_str:
                # ISO format: 2024-01-01T12:00:00.123456Z
                timestamp_str = timestamp_str.replace('Z', '+00:00')
                return datetime.fromisoformat(timestamp_str)
            else:
                # Try parsing as Unix timestamp
                return datetime.fromtimestamp(float(timestamp_str))
        except (ValueError, TypeError):
            return datetime.utcnow()
