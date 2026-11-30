# Subscription source reference

The Go CLI can auto-discover and classify nodes from common subscription formats. The Controller still uses static per-VPS YAML templates for projection.

## Supported input now

Provide one sanitized Clash/Mihomo YAML template per VPS:

```yaml
proxies:
  - name: RackNerd LA XHTTP-CDN
    type: vless
    server: __PREFERRED_IP__
    port: 443
    uuid: <secret>
    network: xhttp
    tls: true
    servername: <sni>
    reality-opts: {}
    http-opts:
      host: <host>
      path: <xhttp-path>
```

Rules:

- Keep credentials in VPS-side templates only.
- Never send the full template to the router.
- Include direct nodes unchanged.
- Only CDN-compatible XHTTP/WS/gRPC nodes should contain `__PREFERRED_IP__`.
- REALITY, Hysteria2, TUIC, and native UDP nodes must remain direct.

## Discovery flow

```text
Clash/base64/URI/sing-box/Xray source
→ cdn-mesh discover
→ cdn_ok / direct_only / unknown
→ user confirms ambiguous nodes
→ sanitized per-VPS template
→ per-network + per-VPS projection
```

Run discovery on the VPS or a trusted workstation, not on the router:

```bash
cdn-mesh discover --source-file subscription.yaml --json
cdn-mesh discover --source-file subscription.yaml --select node-1234 --profile sj --out selection.json
cdn-mesh template --source-file subscription.yaml --select node-1234 --profile sj --include-direct --out /etc/cdn-mesh/templates/sj.yaml
```

The discovery output and selection file contain no UUIDs or passwords. The rendered template contains credentials and must be written directly to a mode `0600` VPS-side file. Template rendering currently supports Clash YAML/JSON sources; for other formats, ask the user for a sanitized template and never guess credentials.

## Verification

After publication:

- Confirm only `server` changed.
- Confirm SNI, Host, UUID, path, port, and direct nodes are unchanged.
- Confirm `ETag` changes when content changes.
- Confirm `If-None-Match` returns 304 for unchanged content.
