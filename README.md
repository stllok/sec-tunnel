# sec-tunnel

Lightweight, static Rust HTTP / HTTPS (`CONNECT`) / SOCKS5 TCP exit proxy with startup-compiled access control rulesets and post-DNS LAN/VPN egress isolation.

Designed for hardened container environments where workloads must exit to the public internet through a controlled proxy without being able to reach private LAN, VPN, loopback, or cloud metadata networks.

## Features

- **Single-port protocol auto-detection**: Serves plain HTTP forward proxy, HTTP `CONNECT` (HTTPS), and SOCKS5 TCP `CONNECT` (`socks5://` and `socks5h://`) on one port.
- **Startup ruleset compilation**: Validates TOML schema (`deny_unknown_fields`), CIDRs, port ranges, and account references at startup (or via `--check`).
- **DNS-rebinding & IPv6-mapped bypass protection**:
  - Canonicalizes `::ffff:a.b.c.d` to IPv4 on both ingress and egress.
  - Resolves domains inside the proxy and evaluates the `output` chain against **every resolved IP** before dialing — blocked IPs are never connected to.
- **Authentication & IP allowlists**: Per-account `username`, constant-time `password` check, and `allow_ips` CIDR filter (with optional anonymous mode).
- **Input & Output rule chains**: Default-drop chains matching `srcip`, `srcport`, `dstip`, `dstport`, and `account` with comma lists, leading `!` list negation (`!10.0.0.0/8,192.168.0.0/16`), and `ip:port` shorthand (`192.168.1.24:33`), plus `tracing` logs.

## Quick Start

```bash
cp config.example.toml config.toml
# Validate syntax & rule compilation
cargo run --release -- --config config.toml --check
# Run proxy
cargo run --release -- --config config.toml
```

### Docker Compose Deployment

```bash
cp config.example.toml config.toml
# Edit config.toml passwords & subnets, then bind to LAN/VPN IP:
BIND_IP=10.8.0.1 docker compose up -d --build
```

### Container Client Usage

Use `socks5h://` (or HTTP/HTTPS proxy) so DNS resolves on `sec-tunnel` and private DNS rebinding is blocked:

```bash
export HTTP_PROXY="http://container-app:secret@sec-tunnel:1080"
export HTTPS_PROXY="http://container-app:secret@sec-tunnel:1080"
export ALL_PROXY="socks5h://container-app:secret@sec-tunnel:1080"
```

## Filter Syntax

- **Multiple values (OR)**: `"192.168.0.0/24,192.168.1.0/24"`, `"80,443,8000-8080"`, `"app1,app2"`
- **Inverted list (NOR / neither)**: `"!192.168.0.0/24,192.168.1.0/24"` matches when value is in *neither* subnet.
- **Combined `ip:port` shorthand**: `"192.168.1.24:33"`, `"10.0.0.0/8:22"`, `"[fd00::/8]:8080-8090"`
- **Chains**:
  - `[input]`: Runs pre-DNS on `(srcip, srcport, account)`.
  - `[output]`: Runs post-DNS on `(srcip, srcport, dstip, dstport, account)` for every resolved target IP.
  - Both default to `default_action = "drop"` and `log_default_drop = true` (set `log_default_drop = false` to silence default drops).
