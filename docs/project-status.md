# Project status

## Complete

- Static Go binary for Linux ARM64/AMD64/MIPS and Windows.
- OpenWrt one-shot router agent with cron operation.
- Architecture-aware CFST installation and SHA256 verification.
- Bounded `/24` candidate scanning with previous Top-N seeds.
- Top-N upload per network and VPS.
- Per-network + per-VPS policy state.
- Validation threshold, hysteresis, cooldown, and rollback.
- Bounded sample window with decayed ranking (no lifetime-peak lock-in).
- Explicit degradation-based demotion when the active candidate collapses.
- Expiring validation evidence and majority-of-window eligibility.
- Real-path throughput measurement through the VLESS/XHTTP tunnel, feeding
  both ranking and an optional promotion gate.
- Concurrent state-machine locking.
- Persistent request-id replay rejection.
- Pending-action recovery after interrupted publication.
- Versioned subscription projection and manual rollback.
- Native VLESS/XHTTP canary with automatic rollback.
- Real-path quality probes (`/quality`, `cdn-mesh quality`) with automatic rollback.
- Proxy/TUN default-route guard.
- Human-readable `status`, `doctor`, and `explain`.
- Pause, pin, resume, and republish controls.
- Clash/base64/URI/sing-box/Xray node discovery.
- Clash template rendering that preserves node fields.
- Deployment Agent Skill and systemd/cron/Tunnel templates.
- CLI-only operation (`status`, `explain --json`) with no web UI.

## Environment-specific or optional

- Automatic template synchronization from 3x-ui or another panel.
- Telegram/email/webhook alerts.
- Full UID/fwmark isolation for routers that must run a local proxy/TUN.
- Multi-WAN interface binding.
- IPv6 candidates.
- Per-router credentials and mandatory HMAC.
- sing-box/base64/VLESS URI subscription output.
- Multi-user or multi-tenant administration.

## Current boundary

The core measurement, policy, projection, canary, and rollback loop is complete for a single-router Clash/Mihomo deployment over IPv4. Generic panel independence, unattended alerting, and proxy-router isolation remain follow-up work.
