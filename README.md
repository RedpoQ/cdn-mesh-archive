# CDN Mesh (Go)

A static, low-footprint CDN entrance optimizer and subscription projector. One binary can run as the VPS controller or as the OpenWrt router agent.

## Architecture

```text
Router CLI                         VPS Controller
+-------------------+              +----------------------+
| preflight          |              | Ingest               |
| scan (CFST)        | -- HTTPS --->| Policy               |
| validate candidates|              | Projection           |
| upload Top-N       |              | Observer             |
+-------------------+              +----------+-----------+
                                            |
                                            v
                                    Versioned subscriptions
```

The router never chooses the final active IP. It reports Top-N measurements; the VPS policy engine decides.

## Build

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o bin/cdn-mesh-linux-arm64 ./cmd/cdn-mesh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/cdn-mesh-linux-amd64 ./cmd/cdn-mesh
```

Current stripped binary size is about 9.8 MB for ARM64 and 10.4 MB for AMD64, including the native VLESS/XHTTP prober with real-path throughput measurement and Chrome TLS fingerprint. `router install-cfst` pins CFST v2.3.5 and verifies the official SHA256 for the detected architecture.

## Profiles

One name decides the resource budget for the whole deployment. Set `profile` in
both `controller.json` and `router.json`: the tier pre-populates every
cost-bearing field, and anything written explicitly in the file overrides it.

| Profile | Router scan | Path check | Router ≈MiB/day | Controller ≈MiB/day |
|---|---|---|---|---|
| `nano` | 12h, 2×2s | off | 30 | 3 |
| `light` | 12h, 3×2s | 4h | 45 | 41 |
| `balanced` | 12h, 4×3s | 2h | 90 | 206 |
| `full` | 8h, 5×5s | 1h | 281 | 1186 |

Those are upper bounds for one network/VPS pair, assuming 30 Mbps during scan
downloads and ~12 KiB per path probe; a test asserts them so the table cannot
drift. `router check` reports the bytes a probe actually used, so the probe side
of the estimate can be replaced with a measured figure on any host. Controller traffic is
mostly the real-path throughput probe: lower `canary.top_k` or raise
`canary.quality_interval_seconds` to cut it. Every tier keeps the router's
transient footprint around 20 MiB.

```bash
cdn-mesh profile list                                  # table + suggested tier
cdn-mesh profile show balanced --json
cdn-mesh profile detect                                # read /proc/meminfo
cdn-mesh router check --dry-run --config router.json   # cost before enabling
cdn-mesh router cron --config router.json              # exact cron lines
```

`nano` turns off both the periodic path check and the throughput probe: it still
scans, but a degraded route is only noticed at the next scan. `balanced` is used
when no profile is named.

## Commands

```bash
cdn-mesh version
cdn-mesh preflight --config router.json
cdn-mesh discover --source-file subscription.yaml --json
cdn-mesh router install-cfst --target /usr/bin/cfst
cdn-mesh router run --config router.json --log /var/log/cdn-mesh.log --max-log-mib 1
cdn-mesh router check --config router.json --dry-run
cdn-mesh router cron --config router.json
cdn-mesh router scan --config router.json
cdn-mesh router upload --config router.json --csv result.csv
cdn-mesh controller --config controller.json
cdn-mesh status --config controller.json
cdn-mesh doctor --config controller.json
cdn-mesh explain --config controller.json --network mobile-home --vps sj
cdn-mesh republish --config controller.json --network mobile-home --vps sj
cdn-mesh pause --config controller.json --network mobile-home --vps sj
cdn-mesh pin --config controller.json --network mobile-home --vps sj --ip 104.21.74.239
cdn-mesh rollback --config controller.json --network mobile-home --vps sj --version 3
cdn-mesh resume --config controller.json --network mobile-home --vps sj
```

## Node discovery

`cdn-mesh discover` auto-detects Clash YAML/JSON, base64 URI subscriptions, VLESS/VMess/Trojan URIs, sing-box JSON, and Xray JSON. It classifies nodes as `cdn_ok`, `direct_only`, or `unknown` and never prints UUIDs or passwords.

Selections can be saved without credentials:

```bash
cdn-mesh discover --source-file subscription.yaml --select node-1234,node-5678 --profile sj --out selection.json
cdn-mesh template --source-file subscription.yaml --select node-1234 --profile sj --include-direct --out templates/sj.yaml
cdn-mesh canary --template templates/sj.yaml --ip 104.21.74.239 --target 1.1.1.1:80
cdn-mesh quality --template templates/sj.yaml --ip 104.21.74.239 --target 'speed.cloudflare.com:80/__down?bytes=1048576' --bytes 1048576
```

Template rendering currently supports Clash YAML/JSON sources and preserves all node fields except the selected CDN node's `server`.

`status` defaults to a human-readable table; use `--json` for automation. `doctor` checks health, storage, stale measurements, pending actions, and manual overrides.

## Configuration

- `config.example.json`: VPS controller.
- `router.example.json`: OpenWrt router agent.
- Templates: `sj.yaml`, `la.yaml` with `server: __PREFERRED_IP__`.

Token files must be restricted to root or the Controller service group (`0600`/`0640`). The controller binds to loopback by default.

## API

| Method | Path | Auth |
|---|---|---|
| POST | `/measurements` | Upload bearer token |
| POST | `/probes` | Probe bearer token |
| POST | `/quality` | Probe bearer token |
| GET | `/sub/{network}/{vps}/{token}` | Subscription path token |
| GET | `/status` | Status bearer token |
| POST | `/admin/rollback` | Admin bearer token |
| POST | `/admin/resume` | Admin bearer token |
| POST | `/admin/republish` | Admin bearer token |
| POST | `/admin/pause` | Admin bearer token |
| POST | `/admin/pin` | Admin bearer token |
| GET | `/healthz` | None |

## Safety

- Per-network and per-VPS policy state; optional per-network upload and probe tokens.
- Per-key state-machine locks and persistent replay rejection.
- Pending-action recovery after interrupted publication.
- Probe failures can trigger automatic rollback.
- Manual rollback remains pinned until `resume`.
- Validation with expiry, plus a majority-of-window success threshold before promotion.
- Strict `/24` candidate cap with previous Top-N seeds.
- Native VLESS/XHTTP liveness sweep with automatic rollback.
- Real-path throughput measurement through the tunnel for ranking.
- Proxy/TUN default-route guard before scanning.
- Hysteresis, degradation-based demotion, and cooldown.
- Atomic subscription publication.
- Version files and manual rollback.
- The Controller emits no access logs; disable proxy/Tunnel access logs for token-bearing subscription paths.
- Reported values are bounded so one reporter cannot dominate the ranking.
- No Python/Node runtime on router or VPS. The shadow test script is the only exception and needs `python3`.

## Node quality

The router never picks the active IP. It reports Top-N measurements and the
Controller decides, but the decision is built so that a candidate has to keep
earning the route:

- **Recent standing, not a lifetime peak.** Each candidate keeps a bounded
  window of samples. Ranking uses the median of the newest samples, decayed by
  age (`score_half_life_seconds`), so one lucky measurement cannot pin an IP.
- **Explicit demotion.** A challenger wins either by clearly beating the
  incumbent (`hysteresis`) or because the incumbent fell well below its own
  reference (`degrade_margin`) while someone else is currently better. Without
  this second rule a route could only ever degrade.
- **Time-boxed evidence.** `validation_ttl_seconds` expires old validations, and
  eligibility needs a majority of good samples from the newest window, so a
  candidate that worked yesterday is not trusted today.
- **Real-path measurement.** CFST throughput is measured near the edge. When a
  quality target is configured the Controller also pulls bytes through the real
  VLESS/XHTTP tunnel and records handshake, TTFB and delivered throughput;
  ranking prefers that number, and `min_real_speed_mbps` turns it into a gate.
- **Five-minute latency signal.** The liveness sweep already handshakes every
  candidate; that handshake plus TTFB is retained as a bounded probe window and
  used twice: `latency_ceiling_ms` makes a slow candidate ineligible, and a
  challenger whose median path latency is `probe_hysteresis` better replaces the
  incumbent. Congestion is therefore caught in minutes instead of in the
  twelve-hour measurement cycle. This adds no load to the router: the Controller
  derives it from probes it already runs.
- **Router-side path check.** On tiers that enable it, `router check` runs
  between scans and reports one handshake plus TTFB per candidate, so a
  client-side regression is visible without waiting for the twelve-hour cycle.
  It never reads a response body and exits immediately.
- **Per-profile budgets.** `profile` names one cost class for the whole
  deployment; the documented ceilings are asserted by tests.
The default gates are deliberately honest: `min_speed_mbps: 5` and
`max_loss: 0.05`. `doctor` warns when a target has no eligible candidate instead
of silently serving a stale IP.

## XHTTP canary

When `canary.enabled` is true, the Controller sweeps every candidate target with a real TLS/HTTP2 + VLESS/XHTTP handshake every `interval_seconds` (liveness, used for failover), and every `quality_interval_seconds` it additionally pulls `quality_bytes` through the same tunnel to measure delivered throughput and TTFB. Two consecutive real-path failures trigger policy rollback. Credentials stay in VPS-side templates.

Throughput sweeps cost real traffic: `top_k` (default 3) candidates × `quality_bytes` (default 1 MiB) × `quality_interval_seconds` (default 30 min). Size those three together if the VPS has a transfer quota.

Check one candidate by hand before enabling it:

```bash
cdn-mesh quality --template /etc/cdn-mesh/templates/sj.yaml --ip 104.21.74.239
```

The router refuses to scan when its default route looks like TUN/WG unless `allow_proxy_route` is explicitly enabled after network isolation is verified.

## Operations

There is no web UI. Use the CLI over SSH; `status` and `explain --json` are the automation entry points.

## Deployment

The project includes an Agent Skill at `.agents/skills/cdn-mesh-deploy/` and deterministic templates under `deploy/`.

Supported workflows:

```text
plan → apply → verify → status → rollback
```

Deployment defaults to shadow mode and preserves the existing service/subscriptions until cutover is explicitly approved.

## Verification

```bash
go test ./...
go test -race ./...
go vet ./...
```

The repository also includes a VPS shadow test script under `scripts/`.

See `docs/operations.md` for unattended operation and `docs/project-status.md` for the current completeness boundary.



