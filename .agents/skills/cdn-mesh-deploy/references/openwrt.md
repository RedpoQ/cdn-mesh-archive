# OpenWrt deployment reference

## Architecture mapping

| `uname -m` | Go/CFST asset |
|---|---|
| `aarch64` | `arm64` |
| `x86_64` | `amd64` |
| `armv7l` | `armv7` |
| `armv6l` | `armv6` |
| `armv5tel` | `armv5` |
| `mips` | `mips` |
| `mipsel` | `mipsle` |

Do not infer the architecture from the router model name.

## Dependencies

The Go binary is static and needs no runtime. CFST is an external static binary.

Check package manager:

```sh
command -v apk || command -v opkg
```

Required tools for deployment and operation:

- `ca-bundle`
- `curl` only for deployment verification
- `flock` only for legacy wrappers
- `ip`/`nft` only if measurement isolation is later enabled

## Paths

Recommended:

```text
/usr/bin/cdn-mesh
/usr/bin/cfst
/etc/cdn-mesh/router.json
/etc/cdn-mesh/upload.token
/etc/cdn-mesh/probe.token
/etc/cfst-ip.txt
/etc/cfst-result.csv
/var/log/cdn-mesh.log
```

Config and token files must be root-only:

```sh
chmod 600 /etc/cdn-mesh/router.json /etc/cdn-mesh/upload.token /etc/cdn-mesh/probe.token
```

## Cron

The router agent is one-shot. Use cron, not a resident service. Generate the
exact lines for the deployed tier instead of hand-editing them:

```sh
cdn-mesh router cron --config /etc/cdn-mesh/router.json
```

For `balanced` that prints:

```cron
37 */12 * * * /usr/bin/cdn-mesh router run --config /etc/cdn-mesh/router.json --log /var/log/cdn-mesh.log --max-log-mib 1
13 */2 * * * /usr/bin/cdn-mesh router check --config /etc/cdn-mesh/router.json --log /var/log/cdn-mesh.log --max-log-mib 1
```

`router run` scans and uploads; `router check` performs one handshake per
candidate in the last scan result and reports path latency. Check the cost before
enabling it:

```sh
cdn-mesh router check --config /etc/cdn-mesh/router.json --dry-run
```

`nano` has no check line at all. Pick a minute that does not overlap the existing
CFST job during migration. `router run` rotates its log at 1 MiB and retries
transient upload failures three times with the same idempotency key.

## Preflight

```sh
cdn-mesh preflight --config /etc/cdn-mesh/router.json
```

Check:

- Correct architecture.
- The profile matches the hardware (`cdn-mesh profile detect` suggests one).
- CFST exists and is executable.
- CIDR file exists.
- Token file exists and is not empty.
- Probe token exists when the profile enables the periodic check.
- Enough free overlay for result/log files.

## Proxy isolation warning

If Mihomo, PassWall, OpenClash, or another TUN/proxy is active, CFST may measure through the proxy. The agent detects common TUN/WG default routes and refuses to scan unless `allow_proxy_route=true` is explicitly set after direct-WAN routing is verified. Full UID/fwmark isolation is still environment-specific; do not claim direct-WAN measurement when the guard is bypassed.

## Multi-WAN

The current agent uses the default route. If the router has multiple WANs, bind/select the intended WAN before production use. Interface binding is not yet implemented for the CFST child process.
