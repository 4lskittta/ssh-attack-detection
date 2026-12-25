"""
Feature extraction for SSH attack detection.
Extracts features from honeypot data for ML model training.
"""

import numpy as np
from collections import Counter
from datetime import datetime
from typing import Any, Dict


class FeatureExtractor:
    """Extract features from SSH attack data for ML models."""

    def extract_ip_features(self, ip_data: Dict[str, Any]) -> Dict[str, float]:
        """
        Extract features for a single IP address.

        Args:
            ip_data: Dictionary containing events for an IP
                - login_attempts: List of login attempt dicts
                - commands: List of command dicts
                - sessions: List of session dicts
                - timestamps: List of all event timestamps

        Returns:
            Dictionary of feature names to values
        """
        features = {}

        login_attempts = ip_data.get('login_attempts', [])
        commands = ip_data.get('commands', [])
        sessions = ip_data.get('sessions', [])
        timestamps = ip_data.get('timestamps', [])

        # Basic counts
        features['login_count'] = len(login_attempts)
        features['failed_login_count'] = sum(1 for la in login_attempts if la.get('success') == 0)
        features['successful_login_count'] = sum(1 for la in login_attempts if la.get('success') == 1)
        features['command_count'] = len(commands)
        features['session_count'] = len(sessions)

        # Login success rate
        if features['login_count'] > 0:
            features['login_success_rate'] = features['successful_login_count'] / features['login_count']
        else:
            features['login_success_rate'] = 0.0

        # Failed login rate
        if features['login_count'] > 0:
            features['failed_login_rate'] = features['failed_login_count'] / features['login_count']
        else:
            features['failed_login_rate'] = 0.0

        # Unique usernames attempted
        # Unique usernames (handle NaN/None)
        usernames = []
        for la in login_attempts:
            uname = la.get('username', '')
            if uname and isinstance(uname, str) and uname.strip():
                usernames.append(uname)
        features['unique_username_count'] = len(set(usernames))
        # Ratio of unique usernames to total login attempts (how much they spray credentials)
        if features['login_count'] > 0:
            features['unique_username_ratio'] = features['unique_username_count'] / features['login_count']
        else:
            features['unique_username_ratio'] = 0.0

        # Unique commands (handle NaN/None)
        command_strings = []
        for cmd in commands:
            cmd_str = cmd.get('command', '')
            if cmd_str and isinstance(cmd_str, str) and cmd_str.strip():
                command_strings.append(cmd_str)
        features['unique_command_count'] = len(set(command_strings))

        # Command diversity (unique commands / total commands)
        if features['command_count'] > 0:
            features['command_diversity'] = features['unique_command_count'] / features['command_count']
        else:
            features['command_diversity'] = 0.0

        # Timing features (for low-and-slow vs bursty detection)
        if len(timestamps) >= 2:
            timestamps_sorted = sorted([ts for ts in timestamps if isinstance(ts, datetime)])
            time_span = (timestamps_sorted[-1] - timestamps_sorted[0]).total_seconds()
            features['time_span_seconds'] = time_span

            # Average time between events
            if len(timestamps_sorted) > 1:
                intervals = [
                    (timestamps_sorted[i+1] - timestamps_sorted[i]).total_seconds()
                    for i in range(len(timestamps_sorted) - 1)
                ]
                features['avg_interval_seconds'] = np.mean(intervals) if intervals else 0.0
                features['min_interval_seconds'] = np.min(intervals) if intervals else 0.0
                features['max_interval_seconds'] = np.max(intervals) if intervals else 0.0
                features['std_interval_seconds'] = np.std(intervals) if intervals else 0.0
            else:
                features['avg_interval_seconds'] = 0.0
                features['min_interval_seconds'] = 0.0
                features['max_interval_seconds'] = 0.0
                features['std_interval_seconds'] = 0.0
        else:
            features['time_span_seconds'] = 0.0
            features['avg_interval_seconds'] = 0.0
            features['min_interval_seconds'] = 0.0
            features['max_interval_seconds'] = 0.0
            features['std_interval_seconds'] = 0.0

        # Events per minute (overall rate)
        if features['time_span_seconds'] > 0:
            total_events = len(timestamps)
            features['events_per_minute'] = (total_events / features['time_span_seconds']) * 60
        else:
            features['events_per_minute'] = 0.0

        # Login-specific rate and burstiness (max logins in any 1-minute window)
        login_timestamps = [
            la.get('timestamp') for la in login_attempts if isinstance(la.get('timestamp'), datetime)
        ]
        if login_timestamps:
            login_timestamps.sort()
            total_logins = len(login_timestamps)
            if features['time_span_seconds'] > 0:
                features['logins_per_minute'] = (total_logins / features['time_span_seconds']) * 60
            else:
                features['logins_per_minute'] = 0.0

            # Two-pointer sliding window to find maximum number of logins in any 60-second window
            max_in_window = 0
            j = 0
            for i in range(total_logins):
                start_t = login_timestamps[i]
                # Move j while events are within 60 seconds
                while j < total_logins and (login_timestamps[j] - start_t).total_seconds() <= 60:
                    j += 1
                window_count = j - i
                if window_count > max_in_window:
                    max_in_window = window_count
            features['max_logins_per_minute'] = float(max_in_window)
        else:
            features['logins_per_minute'] = 0.0
            features['max_logins_per_minute'] = 0.0

        # Session duration features
        session_durations = [s.get('duration_seconds', 0) for s in sessions if s.get('duration_seconds')]
        if session_durations:
            features['avg_session_duration'] = np.mean(session_durations)
            features['max_session_duration'] = np.max(session_durations)
            features['min_session_duration'] = np.min(session_durations)
        else:
            features['avg_session_duration'] = 0.0
            features['max_session_duration'] = 0.0
            features['min_session_duration'] = 0.0

        # Command sequence features (Markov-chain style)
        if len(command_strings) >= 2:
            # Bigram transitions
            bigrams = [(command_strings[i], command_strings[i+1])
                      for i in range(len(command_strings) - 1)]
            unique_bigrams = len(set(bigrams))
            features['unique_bigram_count'] = unique_bigrams
            features['bigram_diversity'] = unique_bigrams / len(bigrams) if bigrams else 0.0
        else:
            features['unique_bigram_count'] = 0
            features['bigram_diversity'] = 0.0

        # Suspicious command patterns
        suspicious_commands = ['wget', 'curl', 'nc', 'netcat', 'python', 'perl',
                              'bash', 'sh', 'rm', 'chmod', 'chown', 'passwd']
        suspicious_count = sum(1 for cmd in command_strings
                              if any(susp in cmd.lower() for susp in suspicious_commands))
        features['suspicious_command_count'] = suspicious_count
        if features['command_count'] > 0:
            features['suspicious_command_rate'] = suspicious_count / features['command_count']
        else:
            features['suspicious_command_rate'] = 0.0

        # Password length statistics (if available)
        # Handle NaN/None values from CSV
        passwords = []
        for la in login_attempts:
            pwd = la.get('password', '')
            # Filter out None, NaN, empty strings, and non-string types
            if pwd and isinstance(pwd, str) and pwd.strip():
                passwords.append(pwd)

        if passwords:
            password_lengths = [len(p) for p in passwords]
            features['avg_password_length'] = np.mean(password_lengths)
            features['min_password_length'] = np.min(password_lengths)
            features['max_password_length'] = np.max(password_lengths)
        else:
            features['avg_password_length'] = 0.0
            features['min_password_length'] = 0.0
            features['max_password_length'] = 0.0

        # Time-based features (hour of day patterns)
        if timestamps:
            hours = [ts.hour for ts in timestamps if isinstance(ts, datetime)]
            if hours:
                # Most active hour
                hour_counter = Counter(hours)
                features['most_active_hour'] = hour_counter.most_common(1)[0][0]
                # Hour diversity
                features['unique_hours'] = len(set(hours))
            else:
                features['most_active_hour'] = 0
                features['unique_hours'] = 0
        else:
            features['most_active_hour'] = 0
            features['unique_hours'] = 0

        return features
