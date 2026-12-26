-- Sentinel PostgreSQL Schema Migration (001_init_postgres.sql)
-- Production schema for multi-node or high-volume deployments.

CREATE TABLE IF NOT EXISTS servers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    ip INET NOT NULL,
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
    has_oob BOOLEAN NOT NULL DEFAULT FALSE,
    simulated BOOLEAN NOT NULL DEFAULT FALSE,
    fail_count INTEGER NOT NULL DEFAULT 0,
    success_count INTEGER NOT NULL DEFAULT 0,
    last_heartbeat TIMESTAMPTZ,
    last_state_change TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS server_metrics (
    id BIGSERIAL PRIMARY KEY,
    server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    cpu_percent DOUBLE PRECISION NOT NULL,
    ram_percent DOUBLE PRECISION NOT NULL,
    disk_percent DOUBLE PRECISION NOT NULL,
    rx_mbps DOUBLE PRECISION NOT NULL,
    tx_mbps DOUBLE PRECISION NOT NULL,
    latency_ms DOUBLE PRECISION NOT NULL,
    packet_loss_percent DOUBLE PRECISION NOT NULL,
    active_connections INTEGER NOT NULL,
    icmp_reachable BOOLEAN NOT NULL,
    service_healthy BOOLEAN NOT NULL,
    tunnel_healthy BOOLEAN NOT NULL,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_pg_metrics_server_time ON server_metrics(server_id, recorded_at DESC);

CREATE TABLE IF NOT EXISTS cloudflare_accounts (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    zone_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    masked_token TEXT NOT NULL,
    token_encrypted TEXT NOT NULL,
    dry_run BOOLEAN NOT NULL DEFAULT TRUE,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    last_sync_at TIMESTAMPTZ,
    last_error TEXT DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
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
    proxied BOOLEAN NOT NULL DEFAULT FALSE,
    previous_proxied BOOLEAN NOT NULL DEFAULT FALSE,
    primary_server_id TEXT DEFAULT '',
    fallback_order JSONB NOT NULL DEFAULT '[]'::jsonb,
    auto_failover BOOLEAN NOT NULL DEFAULT FALSE,
    last_switch_at TIMESTAMPTZ,
    last_switch_reason TEXT DEFAULT '',
    simulated BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS backups (
    id TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    server_id TEXT NOT NULL,
    category TEXT NOT NULL,
    description TEXT DEFAULT '',
    file_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes BIGINT NOT NULL,
    encrypted BOOLEAN NOT NULL DEFAULT TRUE,
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    restored_from_id TEXT DEFAULT '',
    status TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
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
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
