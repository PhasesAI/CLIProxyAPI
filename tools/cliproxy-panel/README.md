# Local CLIProxyAPI credential panel

This panel is intended to run on the operator's workstation. It binds to
`127.0.0.1`, creates an SSH loopback tunnel to the VPS, and exposes only
credential synchronization and redacted status operations.

It supports local JSON credential upload, automatic synchronization every 30
seconds, refresh-all and per-account refresh, enable/disable, delete, download,
field editing, model listing, account-pinned verification, quota fetch/reset,
OAuth login and targeted re-authentication, SIWC status/binding for Codex, plus
expiry, quota, request totals, recent request buckets, and success-rate display.
It deliberately omits configuration editing, arbitrary upstream API calls,
plugin installation, and log deletion.

The VPS management password is generated locally under
`~/.config/cliproxy-panel/management.key`. The panel places it in the VPS
tmpfs at `/mnt/tee-ram/management.env`. The SSH tunnel terminates at
`127.0.0.1:8317` on the VPS, and the gateway keeps `allow-remote: false`.

Run:

```bash
python3 tools/cliproxy-panel/panel.py
```

Open `http://127.0.0.1:8787/`. This serves the upstream CLIProxyAPI Management
Center interface with the Auth Files and Quota sections enabled. The local
proxy rejects configuration writes, plugin management, log deletion, routing
administration, and arbitrary upstream API calls. The older compact credential
view remains available at `http://127.0.0.1:8787/simple`.

The OAuth files remain on the workstation. The VPS copies live in tmpfs and
disappear on reboot. Starting this panel again rehydrates them automatically.
