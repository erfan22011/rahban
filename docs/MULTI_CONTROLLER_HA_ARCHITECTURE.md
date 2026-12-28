# Rahban — Future Multi-Controller HA Architecture (Migration Design)

> **Status:** Design document only. **Rahban currently runs in `scope: "single_controller"` mode.** Do NOT enable multi-controller claims until a real Raft backend and 3-VM/5-VM failure-injection tests are executed and verified.

## 1. Current Production Mode vs. Target HA Mode
- **Current (Phase 1–3):** Single authoritative `sentinel-core` with atomic `fsync`+rename JSON store (`internal/store/store.go`), zero external Go dependencies (`go.mod`: `go 1.23`), internal ECDSA P-256 CA, TLS 1.3 mTLS agent listener, `opMu → Store.mu` lock order, `cluster.EvaluateEligibility`, `cluster.CanAutoHeal`, and bounded `EventDeduplicator`.
- **Target (Future Phase 4 HA):** 3-controller (or 5-controller) Raft consensus group with strict leader fencing, quorum-gated mutations, mTLS peer mesh, and shared cluster key wrapping.

## 2. Consensus Engine Evaluation
| Criterion | `hashicorp/raft` + `raft-boltdb/v2` | `go.etcd.io/etcd/raft/v3` |
|---|---|---|
| Go 1.23 / zero-CGO | Pure Go, compatible | Pure Go, compatible |
| Integration effort | Medium (ships transport, log store, snapshot store) | High (library-only; must build transport, WAL, tick loop) |
| Operational footprint | Low (~20–40 MB RAM per controller) | Lower with custom tuning, higher engineering risk |
| **Recommendation** | **Preferred** behind an opt-in build tag (`-tags ha`) so single-controller keeps zero external deps. | Only consider if embedding into existing etcd infra. |

## 3. FSM & Replication Boundaries
- **Must replicate deterministically via Raft `Apply(logEntry)`:**
  - Cluster config (`ID`, `Name`, `Epoch`, `LeaderID`)
  - Node membership (`MembershipState`, `NodeState`, `Maintenance`, `Isolated`, `AutoHealDisabled`)
  - Managed tunnel specs (`Tunnels`), DNS records (`DNSRecords`), LB/TrafficSplit policy, issued certificate serials + CRL revocations
  - Pending/cancelled `AgentCommand` entries (with `Epoch` + `ControllerID` fencing)
- **Must remain local (non-replicated):**
  - Transient metrics/heartbeats (high churn, reconstructable from live agents)
  - Per-node `.master.key`, `.admin.token`, `EventDeduplicator` ring buffer
  - Raw encrypted credentials unless wrapped by a shared cluster KEK / KMS

## 4. Storage, WAL & Snapshots
- Replace full-JSON snapshot writes in HA mode with a durable WAL (`bbolt` or Raft log store) with `fsync` on every term/vote/entry append.
- Periodic FSM snapshots serialized versioned (`schema_version`) + SHA-256 verified, streamed via Raft `InstallSnapshot` to lagging followers.

## 5. Identity, Peer mTLS & Key Management
- Issue **separate controller certificates** (`SignControllerCSR` with `ExtKeyUsageClientAuth | ExtKeyUsageServerAuth`, OU=`Rahban Controller`), strictly separated from Agent certs (`OU=Rahban Agent`, `ClientAuth` only).
- Dedicated peer-controller listener enforcing **`tls.RequireAndVerifyClientCert`** (never `VerifyClientCertIfGiven`).
- Replicate CRL revocations through the Raft log so every controller enforces revocations immediately across restarts.

## 6. Leader Election, Term Fencing & Quorum
- Term-based leader election with randomized election timeouts (e.g., 150–300ms) and heartbeats (50ms).
- **Quorum:** `(N / 2) + 1` (3 nodes → quorum 2, tolerates 1 failure; 5 nodes → quorum 3, tolerates 2 failures).
- **During quorum loss:** reject all authoritative mutations (`cluster`, `failover`, `DNS`, `LB`, `tunnel_create/update/delete`); allow read-only dashboard/monitoring only.
- **Agent fencing:** attach `(ControllerID, Epoch)` to every `AgentCommand`; agents persist `lastSeenEpoch` and reject any command with `cmd.Epoch < lastSeenEpoch`.

## 7. Safe Migration Strategy
1. Keep single-controller JSON mode as default (`scope: "single_controller"`).
2. Extract a `StateBackend` interface covering `Store` mutations.
3. Introduce opt-in Raft backend in a separate package/build tag with `go test -race` on Linux CI.
4. Provide an offline `rahban-migrate snapshot-to-raft` tool that validates backup integrity before seeding node 1 of a 3-node cluster.
5. Run all 23 failure-injection scenarios (leader kill, minority/majority/full partitions via `tc netem`/`iptables`, snapshot recovery, revoked peer cert) on disposable Linux VMs before declaring HA supported.
