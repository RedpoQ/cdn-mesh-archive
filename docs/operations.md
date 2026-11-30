# Operations

## Normal operation

The system is designed to run unattended:

```text
Router every 12 hours
→ bounded CFST scan
→ TLS/HTTP validation
→ Top-N upload per VPS
→ Controller policy decision
→ versioned subscription publication
→ Clash/Mihomo subscription refresh
```

The VPS Controller also runs a real VLESS/XHTTP canary every five minutes when enabled. Two consecutive failures trigger automatic rollback.

## Daily checks

No action is required when everything is healthy. For an occasional check:

```bash
cdn-mesh doctor --config /etc/cdn-mesh/controller.json
cdn-mesh status --config /etc/cdn-mesh/controller.json
cdn-mesh explain --config /etc/cdn-mesh/controller.json --network mobile-home --vps sj
```

Router:

```bash
cdn-mesh preflight --config /etc/cdn-mesh/router.json
tail -n 20 /var/log/cdn-mesh.log
```

## Subscription cutover

1. Deploy the Controller on a new loopback port.
2. Verify `/healthz`, `/status`, and both subscriptions.
3. Add Tunnel routes for `/sub/{network}/{vps}/{token}`.
4. Update Clash/Mihomo profile URLs.
5. Refresh subscriptions and compare content hashes.
6. Keep the previous service available until verification is complete.

Do not print subscription URLs or tokens in logs or chat.

## Manual controls

```bash
# Refresh the current template immediately
cdn-mesh republish --config controller.json --network mobile-home --vps sj

# Freeze automatic policy changes
cdn-mesh pause --config controller.json --network mobile-home --vps sj

# Pin a validated candidate
cdn-mesh pin --config controller.json --network mobile-home --vps sj --ip 104.21.74.239

# Resume automatic policy
cdn-mesh resume --config controller.json --network mobile-home --vps sj

# Republish a previous version as a new one (keeps the old record intact)
cdn-mesh rollback --config controller.json --network mobile-home --vps sj --version 2
```

A manual rollback stays pinned until `resume`. It publishes the old content under
a new version number and records `rollback_of`, so the source version keeps its
own metadata. The controller keeps the newest 10 versions per subscription.

## Profiles

`profile` in `controller.json` and `router.json` selects the deployment's cost
class. Anything written explicitly overrides the tier, so a single value can be
tuned without leaving the tier.

| Profile | Router scan | Router path check | Controller probes |
|---|---|---|---|
| `nano` | 12h, 2 download tests × 2s | off | liveness only, 15 min |
| `light` | 12h, 3×2s | every 4h, 3 IPs | + 512 KiB throughput every 60 min |
| `balanced` | 12h, 4×3s | every 2h, 5 IPs | + 1 MiB throughput every 30 min |
| `full` | 8h, 5×5s | every 1h, 6 IPs | + 2 MiB throughput every 15 min |

`cdn-mesh profile list` prints the traffic estimate next to each tier and marks
the one this host suggests. `cdn-mesh router check --dry-run` prints exactly how
many probes and bytes the next path check will use, without sending anything.

Use `nano` when the router has 64 MiB of RAM or the uplink is metered; use
`light` for typical OpenWrt; `balanced` is the default; `full` assumes an
unrestricted VPS and a fast link.

## Per-network tokens

A single upload token lets any reporter write for any allowed network, because
`network_id` comes from the request body. One operator with one network is fine.
More than one reporter, or more than one operator, is not: bind a token per
network.

```json
"upload_token_files": {
  "mobile-home": "/etc/cdn-mesh/upload.mobile-home.token",
  "office": "/etc/cdn-mesh/upload.office.token"
},
"probe_token_files": {
  "mobile-home": "/etc/cdn-mesh/probe.mobile-home.token"
}
```

A network without an entry still falls back to `upload_token_file` /
`probe_token_file`, so this can be rolled out one network at a time. Reported
values are bounded (`speed_mbps` 10000, latencies 600000 ms): the score is
linear in speed, so one absurd sample would otherwise dominate every honest
candidate.
## Canary

Two loops run when `canary.enabled` is true:

- Liveness every `interval_seconds`: real TLS/HTTP2 + VLESS/XHTTP handshake per
  candidate (active IP + `top_k` strongest). Two consecutive real-path failures
  roll the active candidate back.
- Each sweep runs `sweep_concurrency` probes in parallel under a wall-clock
  `sweep_budget_seconds` budget (default: two thirds of the liveness interval).
  A probe cut short by the budget is counted as skipped, never as a failure, so
  a controller with many networks degrades into staler data instead of reporting
  false outages or falling behind its own ticker.
- Quality every `quality_interval_seconds`: the same handshake plus
  `quality_bytes` pulled through the tunnel, recorded as handshake / TTFB /
  delivered throughput. This number drives ranking and feeds `min_real_speed_mbps`.

The liveness loop is what makes the system react in minutes: each result also
feeds a bounded path-latency window (`latency_ceiling_ms`, `probe_hysteresis`),
so congestion is caught long before the router's next twelve-hour upload. It adds
no load to the router: the Controller measures from data it already collects.

Manual one-shot check through the real tunnel:

```bash
cdn-mesh canary \
  --template /etc/cdn-mesh/templates/sj.yaml \
  --ip 104.21.74.239 \
  --target 1.1.1.1:80 \
  --timeout 8
```

The canary performs a real TLS/HTTP2 + VLESS/XHTTP handshake. It requires exactly one VLESS XHTTP node in the template. Credentials remain VPS-side.

`cdn-mesh quality` uses the same handshake but also pulls bytes through the
tunnel, so it reports what the node actually delivers:

```bash
cdn-mesh quality --template /etc/cdn-mesh/templates/sj.yaml --ip 104.21.74.239 \
  --target 'speed.cloudflare.com:80/__down?bytes=1048576' --bytes 1048576
```

## Tuning selection quality

| Setting | Effect |
|---|---|
| `min_speed_mbps` | Hard floor on the latest sample. Raise until marginal IPs are rejected. |
| `max_loss` | Hard ceiling on loss. Above ~5% a proxy entrance is unusable. |
| `hysteresis` | How much better a challenger must be to take over. |
| `degrade_margin` | How far the incumbent must fall below its own reference before it is replaced. |
| `score_half_life_seconds` | How fast an old sample stops counting. |
| `validation_ttl_seconds` | How long a validation is trusted. Keep it above the router upload interval. |
| `min_real_speed_mbps` | Requires measured tunnel throughput before promotion. Needs `canary.quality_target`. |
| `real_ttl_seconds` | How long a real-path sample stays usable. |
| `latency_ceiling_ms` | Makes a candidate ineligible when its median path latency (probe handshake + TTFB) exceeds this. `0` disables the gate. |
| `probe_hysteresis` | How much lower the challenger's median path latency must be before it takes over. |
| `probe_min_samples` | Successful liveness samples needed before latency is trusted (bounded window of 6). |
| `probe_ttl_seconds` | How long a liveness sample may drive decisions; keep it at least 3× `interval_seconds`. |
| `canary.sweep_concurrency` | Probes in flight per sweep, 1–8. Higher shortens a sweep, costs more VPS CPU. |
| `canary.sweep_budget_seconds` | Wall-clock ceiling per sweep; must not exceed `interval_seconds`. |

Router-side knobs (`router.json`, normally set by the profile):

| Setting | Effect |
|---|---|
| `check.enabled` | Whether the cheap path check runs between scans. |
| `check.interval_minutes` | Check cadence; drives the daily probe count. |
| `check.max_ips` | Candidates checked per VPS; drives bytes per round. |
| `check.concurrency` | 1–4. Keep low on single-core routers. |
| `check.timeout_seconds` | Per-probe budget; a slow edge fails fast. |
| `scan.download_count` / `scan.download_secs` | The dominant scan cost: tests × seconds. |

Sanity check after changing them:

```bash
cdn-mesh doctor --config /etc/cdn-mesh/controller.json   # warns about zero eligible candidates
cdn-mesh explain --config /etc/cdn-mesh/controller.json --network mobile-home --vps sj
```

`explain` shows `score` (last sample), `window` (recent median used for ranking),
`peak` (historical reference only) and the real-path columns when available.

## Router safety

- CFST candidates are capped and seeded from previous Top-N results.
- Logs rotate at 1 MiB by default.
- Upload retries transient failures three times with the same idempotency key.
- The router refuses to scan when the default route looks like TUN/WG unless explicitly overridden after direct-WAN routing is verified.

## Rollback

Use the deployment Agent Skill or restore the backed-up cron, systemd, Tunnel, and profile configuration. Keep `/var/lib/cdn-mesh` unless deletion is explicitly approved.

## Known unattended gap

The system can detect stale measurements, expired validation, and failed real-path
probes, but it does not yet push notifications. Add Telegram, email, or webhook
alerts before relying on it without periodic manual checks.

## First activation

With the router on a 12-hour cron and `promote_after: 2`, the first promotion
needs two upload cycles (~24h). Run `cdn-mesh router scan` twice by hand during a
fresh deployment if you do not want to wait.



