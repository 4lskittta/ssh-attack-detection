-- ClickHouse schema for SSH attack detection system

-- Login attempts table
CREATE TABLE IF NOT EXISTS ssh_guard.login_attempts
(
    timestamp DateTime,
    ip_address String,
    username String,
    password String,
    success UInt8,
    session_id String,
    event_id String
)
ENGINE = MergeTree()
PARTITION BY toYYYYMM(timestamp)
ORDER BY (timestamp, ip_address)
TTL timestamp + INTERVAL 1 YEAR;

-- Commands table
CREATE TABLE IF NOT EXISTS ssh_guard.commands
(
    timestamp DateTime,
    session_id String,
    ip_address String,
    username String,
    command String,
    command_id String
)
ENGINE = MergeTree()
PARTITION BY toYYYYMM(timestamp)
ORDER BY (timestamp, session_id, ip_address)
TTL timestamp + INTERVAL 1 YEAR;

-- Sessions table
CREATE TABLE IF NOT EXISTS ssh_guard.sessions
(
    session_id String,
    ip_address String,
    start_time DateTime,
    end_time Nullable(DateTime),
    username Nullable(String),
    success UInt8,
    duration_seconds Nullable(UInt32),
    command_count UInt32,
    protocol String
)
ENGINE = ReplacingMergeTree()
ORDER BY session_id;

-- IP activity table (for low-and-slow detection)
CREATE TABLE IF NOT EXISTS ssh_guard.ip_activity
(
    timestamp DateTime,
    ip_address String,
    event_type String,  -- 'login_attempt', 'command', 'session_start', 'session_end'
    session_id Nullable(String),
    username Nullable(String),
    command Nullable(String),
    success Nullable(UInt8)
)
ENGINE = MergeTree()
PARTITION BY toYYYYMM(timestamp)
ORDER BY (ip_address, timestamp)
TTL timestamp + INTERVAL 1 YEAR;
