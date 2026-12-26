-- Sentinel SQLite Schema Migration (001_init.sql)
-- Production schema ready for SQLite single-node deployments.

CREATE TABLE IF NOT EXISTS servers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    ip TEXT NOT NULL,
    ssh_port INTEGER NOT NULL DEFAULT 22,
    role TEXT NOT NULL DEFAULT 'standby',
    status TEXT NOT NULL DEFAULT 'unknown',
    os TEXT DEFAULT '',
    cpu_cores INTEGER DEFAULT 0,
    ram_mb INTEGER DEFAULT 0,
    disk_gb INTEGER DEFAULT 0,
    agent_version TEXT DEFAULT '',
    cert_fingerprint TEXT DEFAULT '',
    region TEXT DEFAULT '',
    provider TEXT DEFAULT '',
    has_oob INTEGER NOT NULL DEFAULT 0,
    simulated INTEGER NOT NULL DEFAULT 0,
    fail_count INTEGER NOT NULL DEFAULT 0,
    success_count INTEGER NOT NULL DEFAULT 0,
    last_heartbeat TEXT,
    last_state_change TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS server_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    cpu_percent REAL NOT NULL,
    ram_percent REAL NOT NULL,
    disk_percent REAL NOT NULL,
    rx_mbps REAL NOT NULL,
    tx_mbps REAL NOT NULL,
    latency_ms REAL NOT NULL,
    packet_loss_percent REAL NOT NULL,
    active_connections INTEGER NOT NULL,
    icmp_reachable INTEGER NOT NULL,
    service_healthy INTEGER NOT NULL,
    tunnel_healthy INTEGER NOT NULL,
    recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_metrics_server_time ON server_metrics(server_id, recorded_at DESC);

CREATE TABLE IF NOT EXISTS tunnels (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    source_server_id TEXT NOT NULL,
    target_server_id TEXT NOT NULL,
    interface_name TEXT NOT NULL,
    local_endpoint TEXT DEFAULT '',
    remote_endpoint TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'unknown',
    is_primary INTEGER NOT NULL DEFAULT 0,
    is_backup INTEGER NOT NULL DEFAULT 0,
    latency_ms REAL DEFAULT 0,
    jitter_ms REAL DEFAULT 0,
    packet_loss_percent REAL DEFAULT 0,
    throughput_mbps REAL DEFAULT 0,
    stability_score REAL DEFAULT 100,
    auto_heal_enabled INTEGER NOT NULL DEFAULT 1,
    failure_reason TEXT DEFAULT '',
    simulated INTEGER NOT NULL DEFAULT 0,
    last_verified TEXT
);

CREATE TABLE IF NOT EXISTS cloudflare_accounts (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    zone_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    masked_token TEXT NOT NULL,
    token_encrypted TEXT NOT NULL,
    dry_run INTEGER NOT NULL DEFAULT 1,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_sync_at TEXT,
    last_error TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dns_records (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL REFERENCES cloudflare_accounts(id) ON DELETE CASCADE,
    cloudflare_record_id TEXT DEFAULT '',
    name TEXT NOT NULL,
    type TEXT NOT NULL,
    content TEXT NOT NULL,
    previous_content TEXT DEFAULT '',
    ttl INTEGER NOT NULL DEFAULT 60,
    proxied INTEGER NOT NULL DEFAULT 0,
    previous_proxied INTEGER NOT NULL DEFAULT 0,
    primary_server_id TEXT DEFAULT '',
    fallback_order_json TEXT DEFAULT '[]',
    auto_failover INTEGER NOT NULL DEFAULT 0,
    last_switch_at TEXT,
    last_switch_reason TEXT DEFAULT '',
    simulated INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS backups (
    id TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    server_id TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT DEFAULT '',
    file_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    encrypted INTEGER NOT NULL DEFAULT 1,
    verified INTEGER NOT NULL DEFAULT 0,
    restored_from_id TEXT DEFAULT '',
    status TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS enrollment_tokens (
    token_hash TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    label TEXT DEFAULT '',
    expires_at TEXT NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    used_by TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS issued_certificates (
    serial_number TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    server_id TEXT NOT NULL,
    common_name TEXT NOT NULL,
    not_before TEXT NOT NULL,
    not_after TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    revoked_at TEXT,
    revoke_reason TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT DEFAULT '',
    server_id TEXT DEFAULT '',
    tunnel_id TEXT DEFAULT '',
    message TEXT NOT NULL,
    details TEXT DEFAULT '',
    actor TEXT NOT NULL,
    simulated INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id TEXT PRIMARY KEY,
    actor TEXT NOT NULL,
    role TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    outcome TEXT NOT NULL,
    details TEXT DEFAULT '',
    ip TEXT DEFAULT '',
    created_at TEXT NOT NULL
);
