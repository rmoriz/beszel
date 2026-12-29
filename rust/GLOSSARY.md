# Glossary — Beszel to Rust

Each term from the original has one name in Rust so every unit uses the same
word. Fill the Rust column as units are ported.

| Term | Meaning in the original | Name in Rust |
| --- | --- | --- |
| Hub | The PocketBase-based server binary (`internal/cmd/hub`, `internal/hub`) that stores metrics and serves the web UI/API. | `beszel-hub` (crate name TBD) |
| Agent | The per-host binary (`internal/cmd/agent`, `agent/`) that collects metrics and connects to the hub. | `beszel-agent` (crate name TBD) |
| System | A monitored machine record in the hub (`systems` collection) tied to an agent fingerprint. | TBD |
| System details | Latest per-system metric snapshot (`system_details` collection). | TBD |
| Fingerprint | Persistent agent identity derived from the host, stored by the hub (`fingerprints` collection). | TBD |
| Universal token | Token that lets an agent register with the hub without pre-adding the system. | TBD |
| API key | Hub-issued credential for external API/MCP clients. | TBD |
| Record / rollup | Stored time-series metrics at different resolutions (`internal/records`). | TBD |
| Alert | Threshold/status rule and notification (`internal/alerts`). | TBD |
| Alert history | Stored alert events (`alerts_history`). | TBD |
| Network monitor | Hub/agent HTTP/TCP/ICMP monitor with latency/status history. | TBD |
| Heartbeat | Periodic push from a system to confirm it is alive. | TBD |
| MCP server | Model Context Protocol server exposing Beszel data (`internal/hub/mcp`). | TBD |
| SMART | Disk health data collected by the agent. | TBD |
| ZFS | ZFS pool/dataset/scrub metrics. | TBD |
| Container | Docker/Podman container statistics. | TBD |
| Proxmox | Proxmox VE guest/host data. | TBD |
| Systemd | Systemd service/timer status and logs. | TBD |
| GPU | Nvidia/AMD/Intel GPU metrics. | TBD |
| Battery | Battery charge/health metrics. | TBD |
| Btrfs | Btrfs filesystem stats. | TBD |
| Wifi | Wi-Fi link statistics. | TBD |
| Hub data dir | `beszel_data` directory holding the SQLite DB and SSH keys. | TBD |
| Base path | URL path prefix the hub is served under (`BASE_PATH`). | TBD |
| Trusted header | Reverse-proxy auth header (`TRUSTED_AUTH_HEADER`). | TBD |
| Quiet hours | Notification suppression window per user/system. | TBD |
