# Troubleshooting reference

## Router

### `scan already running`

Check for a live `cfst` process before removing `/tmp/cdn-mesh-scan.lock`. Never delete an active lock blindly.

### CFST exits non-zero

Check `/tmp/cdn-mesh-scan.log`, CIDR file, free space, timeout, and DNS. Do not increase thread/download budgets without approval.

### Upload fails

Check HTTPS reachability, token file permissions, clock skew, and Controller status. Never print the token.

### Measurements look inflated

Check for an active TUN/proxy. Raw CFST results may represent the proxy exit rather than the selected WAN.

## VPS

### Controller does not start

Check config validation, token files, template placeholder, data-directory permissions, and pending recovery errors.

### Pending action remains

Do not delete state. Fix the underlying storage/template problem and restart; the Controller retries the pending publication or rollback.

### Subscription does not change

Check whether `manual_override` is true. Use `resume` only with approval.

### cloudflared validation fails

Restore the backed-up ingress config. Do not restart cloudflared with an invalid configuration.

## Rollback order

1. Stop new service/cron.
2. Restore init and Tunnel config.
3. Reload daemons.
4. Verify previous service and both subscriptions.
5. Preserve new state directory for forensics.
