# Deployment assets

These files are templates for the deployment Agent Skill in:

```text
.agents/skills/cdn-mesh-deploy/
```

## Files

- `systemd/cdn-mesh.service`: hardened VPS service unit.
- `openwrt/cdn-mesh.cron`: one-shot router schedule.
- `cloudflared/ingress.fragment.yml`: shadow ingress entry to merge, not overwrite.

## Configuration

Use the repository-root examples:

- `config.example.json`
- `router.example.json`

Replace all example hostnames, paths, network IDs, VPS IDs, and tokens. Never commit real tokens or private subscription URLs.

## Deployment order

1. `plan`
2. Back up existing files.
3. Install shadow VPS Controller on a new loopback port.
4. Merge and validate Tunnel ingress.
5. Install router binary/config/cron without removing the legacy job.
6. `verify`
7. Cut over only after explicit approval.
8. Keep rollback backups until verification is complete.
