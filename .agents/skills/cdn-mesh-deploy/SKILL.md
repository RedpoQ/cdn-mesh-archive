---
name: cdn-mesh-deploy
description: Plan, install, configure, verify, inspect, roll back, or remove the CDN Mesh Go controller and OpenWrt router agent over SSH. Use for CDN Mesh deployment, shadow rollout, migration, or recovery. Defaults to read-only planning and requires explicit approval before production changes.
---

# CDN Mesh deployment

Use this skill when the user asks to deploy, migrate, inspect, repair, roll back, or remove `cdn-mesh`.

## Safety rules

1. Start with `plan`. It is read-only.
2. `apply`, `cutover`, `rollback`, and `uninstall` require explicit user approval for the exact target.
3. Never print, echo, copy into chat, or log UUIDs, passwords, bearer tokens, subscription tokens, private subscription URLs, or VPS credentials.
4. Preserve the existing production service, both VPS profiles, subscriptions, cron entries, and cloudflared configuration until cutover is explicitly approved.
5. Prefer a shadow deployment on a new loopback port and a new hostname. Do not replace a working subscription endpoint by default.
6. Back up every file before modifying it. Store backups root-only and record their paths without printing their contents.
7. The router runtime needs outbound HTTPS only. SSH is for deployment, not steady-state operation.
8. Stop on ambiguous architecture, missing templates, low free space, an occupied port, or an unverified binary hash.

## Required inputs

Collect only what is needed:

- Router SSH target and whether it is OpenWrt `apk` or `opkg`.
- VPS SSH target and init system.
- Public HTTPS hostname and existing Tunnel/reverse-proxy owner.
- `network_id`, VPS IDs, and validation host for each VPS.
- Subscription source or sanitized node template for each VPS. Run `cdn-mesh discover` on a trusted VPS/workstation and confirm `cdn_ok` nodes with the user.
- Deployment mode: `shadow` or approved `production`.

If a required input is missing, produce a plan with the missing items instead of guessing.

## Workflow

### `plan`

Read these references first:

- `references/openwrt.md`
- `references/vps.md`
- `references/subscriptions.md`

Inspect without changing:

- OS, architecture, free memory, free flash/disk.
- Existing `cfst`, `cdn-mesh`, `cdn-sub`, cron, systemd, and cloudflared.
- Existing ports and hostnames.
- Existing token/config file paths and permissions, but never contents.
- Whether a router proxy/TUN is active; if so, mark measurement isolation as unresolved.

Output a concise plan containing:

- Target paths and service names.
- Binary architecture and expected size.
- Shadow or production mode.
- Port and hostname.
- Files to create and files to back up.
- Exact cutover and rollback steps.
- Risks and blockers.

### `apply`

Use the templates under `../../../deploy/` relative to this skill only after copying them into the target repository or reading them by absolute path.

Router:

1. Verify architecture with `uname -m` and map it to the Go binary/CFST asset.
2. Install the static binary atomically.
3. Run `cdn-mesh preflight --config ...`.
4. Install CFST only if absent or version/hash is wrong.
5. Write router config and upload token with mode `0600`.
6. Install the cron entry; do not create a resident router service.
7. Run one shadow scan only after approval.

VPS:

1. Create an unprivileged service user and root-owned config/template directories.
2. Install the static binary under `/opt/cdn-mesh`.
3. Generate independent random tokens directly into mode `0600` files.
4. Write Controller config and per-VPS templates.
5. Install the hardened systemd unit.
6. Merge the cloudflared ingress fragment; never overwrite the whole config.
7. Validate cloudflared config before restarting it.
8. Start on a shadow port first and run `verify`.

### `verify`

Run, without exposing secrets:

- `cdn-mesh version`
- Router `cdn-mesh preflight`
- VPS `systemctl is-active cdn-mesh`
- `GET /healthz`
- Human-readable `cdn-mesh status` and `cdn-mesh doctor`
- `cdn-mesh explain --network <id> --vps <id>`
- `cdn-mesh republish` after template changes
- Subscription fetch with ETag and conditional `If-None-Match`
- One approved shadow measurement containing `network_id`, `vps_id`, and unique `request_id`
- Confirm SJ and LA can hold different active IPs.

Report pass/fail per check. A successful health check alone is not sufficient.

### `status`

Collect:

- Service state.
- Last scan/upload result.
- Active IP per `network_id + vps_id`.
- Subscription version and ETag.
- Pending actions, stale measurements, and manual override state.
- Use `pause`, `pin`, and `resume` for explicit operator control.
- Free space and recent errors.

Never include token values or full private subscription URLs.

### `rollback`

1. Stop only the new `cdn-mesh` service or cron entry.
2. Restore backed-up cron, config, systemd, and cloudflared files.
3. Reload the init system and cloudflared.
4. Verify the previous service and both subscriptions.
5. Keep `/var/lib/cdn-mesh` unless the user explicitly approves deletion.

For subscription-only rollback:

```bash
cdn-mesh rollback --config /etc/cdn-mesh/controller.json --network <id> --vps <id> --version <n>
cdn-mesh resume --config /etc/cdn-mesh/controller.json --network <id> --vps <id>
```

Use `resume` only when the user wants automatic policy control again.

### `uninstall`

Requires explicit approval. Stop the new service/cron, remove only files installed by this deployment, restore backups, and preserve data unless deletion is approved.

## Secret handling

Generate tokens on the target without printing them:

```bash
umask 077
openssl rand -hex 32 > /etc/cdn-mesh/upload.token
```

Use separate tokens for upload, probe, admin, status, and each subscription. Do not place tokens in command arguments, shell history, chat, or deployment logs.

## Completion criteria

A deployment is complete only when:

- The correct static binary runs on the target architecture.
- Preflight passes.
- The service survives restart.
- Shadow measurement and subscription projection work.
- SJ and LA are independently addressable.
- Rollback has been tested or explicitly deferred.
- No existing production service or profile was changed without approval.
