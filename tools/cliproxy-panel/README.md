# Local CLIProxyAPI credential panel

This panel is intended to run on the operator's workstation. It binds to
`127.0.0.1`, creates an SSH loopback tunnel to the VPS, and exposes only
credential synchronization and redacted status operations.

It supports local JSON credential upload, automatic synchronization every 30
seconds, refresh-all, enable/disable, delete, expiry display, and runtime quota
observations. It deliberately omits configuration editing, arbitrary upstream
API calls, plugin installation, log deletion, and credential download.

The VPS management password is generated locally under
`~/.config/cliproxy-panel/management.key`. The panel places it in the VPS
tmpfs at `/mnt/tee-ram/management.env`. The SSH tunnel terminates at
`127.0.0.1:8317` on the VPS, and the gateway keeps `allow-remote: false`.

Run:

```bash
python3 tools/cliproxy-panel/panel.py
```

Open `http://127.0.0.1:8787/`.

The OAuth files remain on the workstation. The VPS copies live in tmpfs and
disappear on reboot. Starting this panel again rehydrates them automatically.
