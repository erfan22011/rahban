# Rahban (راهبان) — Intelligent Infrastructure Automation & Self-Healing Platform

Lightweight, zero-CGO Go platform for automated multi-tunnel discovery, adaptive monitoring, Cloudflare DNS failover/failback, concurrent multi-tunnel standby management, traffic splitting, BBR kernel optimization, billing ratio auditing, and encrypted configuration backups.

> **Centralized Single-Panel Architecture:** Install `sentinel-core` on **one** central server only. Managed nodes connect securely via **mTLS 1.3**.

## Key Features

- **Security First:** TLS 1.3 + mTLS 1.3 agent channel, AES-256-GCM encrypted secrets & backups, SHA-256 integrity checks, RBAC (`admin` / `operator` / `viewer`), strict CSP (`script-src 'self'`), SSRF dialer guard, rate limiting, and audit logs.
- **Automatic Read-Only Discovery:** On first startup (or via button), detects existing tunnel interfaces (`wg*`, `gre*`, `ipip*`, `vxlan*`, `tun*`, `ipx*`) and running systemd services (`xray-rev*`, `backhaul*`, `rathole*`, `gost*`, `hysteria*`, `tuic*`, `shadowtls*`, `pengutunnel*`) **without modifying existing configs**.
- **2-Level Tunnel / Transport Catalog:** Clean cascading selector (Tunnel Family → Transport) supporting WireGuard, Gaming WG, Local-IP Mesh, IPX (`icmp`, `bip`), Stealth TLS, Backhaul (`rev`, `tcpmux`, `ws`, `wss`, `wsmux`, `wssmux`, `xwsmux`, `anytls`, `tun`), PenguTunnel transports (metadata/discovery), Xray-Rev, Rathole, Gost, Hysteria, TUIC, ShadowTLS, Paqet, GRE, IPIP, VXLAN, OpenVPN, SSH, Waterwall, Chisel, and FRP.
- **Self-Healing + Cloudflare DNS Sync:** Multi-check health verification (never trusts ICMP alone), hysteresis & cooldown guards, per-server auto-heal toggle, per-record `fallback_order`, port-preserving failover (`conflict_policy: pause_and_restore`), and automatic failback after recovery.
- **Concurrent Multi-Tunnels & Traffic Splitting:** Create multiple concurrent tunnels per server with **unique `tunnel_port`** and **shared `ports` (config ports)**. Optional **Traffic Split** (default: **OFF**) distributes flows with deterministic FNV-1a affinity and auto-excludes downed tunnels.
- **Optional Mesh Rotation & Load Balancing:** Both strictly **OFF by default**. Enable Iran/Foreign mesh rotation or multi-server load balancing explicitly in the panel.
- **Safe BBR & Packet Optimization:** Reversible Linux `sysctl` presets (`balanced`, `low_latency_gaming`, `high_throughput`) with honest non-root status reporting and rollback.
- **Traffic Audit & Billing Ratio Detection:** Tracks real user payload vs. raw tunnel bytes vs. datacenter-billed traffic; flags inflated billing multipliers (`> 1.15x`).
- **Telegram Alarms & 12-Hour Backup Reports (Default: OFF):** Configurable alerts for outage, recovery, failover/switch, and periodic 12h encrypted snapshot reports.
- **Modern Responsive PWA Dashboard:** Dark/Light themes, **FA (RTL) / EN (LTR)**, **Asia/Tehran / UTC** timezone (default: Tehran), **Jalali (Solar) / Gregorian** calendar (default: Jalali), and installable PWA (`manifest.json` + `sw.js`).

## Quick Install (Ubuntu 22.04 / 24.04 / 26.04)

```bash
git clone https://github.com/erfan22011/rahban.git
cd rahban
sudo bash scripts/install-ubuntu.sh
```

To also apply the safe, reversible BBR + `fq` tuning profile during installation:

```bash
sudo bash scripts/install-ubuntu.sh --apply-bbr
```

### Build From Source (Zero-CGO, Static)

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/sentinel-core ./cmd/sentinel-core
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/sentinel-agent ./cmd/sentinel-agent
sudo bash scripts/install-ubuntu.sh
```

### Useful Commands

```bash
# Retrieve your generated admin token
sudo grep SENTINEL_ADMIN_TOKEN /etc/sentinel/core.env

# Service status & logs
systemctl status sentinel-core
journalctl -u sentinel-core -f

# Run unit tests
go vet ./... && go test -v ./...
```

Panel URL after install: `https://<SERVER-IP>:8090`

See **[INSTALL-FA.md](./INSTALL-FA.md)** for complete step-by-step Persian documentation.

## Notes on Untrusted Binaries

Rahban does **not** bundle obfuscated third-party tunnel binaries. `pengutunnel` transport entries are provided solely for safe discovery, monitoring, and catalog organization.

## License

MIT License.
