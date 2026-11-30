# VPS deployment reference

## Paths and user

Recommended:

```text
/opt/cdn-mesh/cdn-mesh
/etc/cdn-mesh/controller.json
/etc/cdn-mesh/templates/sj.yaml
/etc/cdn-mesh/templates/la.yaml
/etc/cdn-mesh/upload.token
/etc/cdn-mesh/probe.token
/etc/cdn-mesh/admin.token
/etc/cdn-mesh/status.token
/var/lib/cdn-mesh
```

Run the Controller as an unprivileged user. Only `/var/lib/cdn-mesh` needs write access.

## Ports

`config.example.json` binds `127.0.0.1:2098`, and the ingress fragment must point at the same port. A legacy service commonly owns 2097 on migrated hosts, so do not rebind it until that service has been retired. Both values are checked against each other by a test.

## Templates

Each VPS template must contain:

```yaml
server: __PREFERRED_IP__
```

Optional:

```yaml
version: __VERSION__
```

Preserve SNI, Host, UUID, XHTTP path, certificate settings, and direct nodes. Only replace the CDN entrance address.

## Tokens

Generate separate random tokens directly into files:

```sh
umask 077
openssl rand -hex 32 > /etc/cdn-mesh/upload.token
openssl rand -hex 32 > /etc/cdn-mesh/probe.token
openssl rand -hex 32 > /etc/cdn-mesh/admin.token
openssl rand -hex 32 > /etc/cdn-mesh/status.token
```

Subscription tokens live in `controller.json`; keep that file mode `0600`.

## systemd

Use the bundled hardened unit. After installation:

```sh
systemctl daemon-reload
systemctl enable --now cdn-mesh
systemctl status cdn-mesh --no-pager
```

The unit should use:

- `NoNewPrivileges=true`
- `ProtectSystem=strict`
- `ProtectHome=true`
- `PrivateTmp=true`
- `ReadWritePaths=/var/lib/cdn-mesh`
- Empty capability bounding set

## cloudflared

Merge a new hostname/path into the existing ingress. Do not replace the complete config.

Example shadow route:

```yaml
- hostname: mesh.example.com
  path: /measurements
  service: http://127.0.0.1:2098
```

Validate before restart:

```sh
cloudflared tunnel ingress validate
```

If validation fails, restore the backup and do not restart cloudflared.

## XHTTP canary

Enable `canary.enabled` only after a manual check succeeds:

```bash
cdn-mesh canary --template /etc/cdn-mesh/templates/sj.yaml --ip <candidate> --target 1.1.1.1:80
```

The Controller then probes active SJ/LA nodes every five minutes. Two consecutive failures trigger rollback. Keep UUIDs only in VPS-side templates.

## URL token logging

Subscription tokens in URL paths may appear in Tunnel/proxy access logs. Disable access logging for subscription routes or use header authentication before production exposure.
