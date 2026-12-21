#!/usr/bin/env python3
"""Local-only CLIProxyAPI credential panel.

The panel uses an SSH loopback tunnel and the narrow credential-management
endpoints. It never exposes a management listener on the LAN and never
downloads credential files from the VPS.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import secrets
import subprocess
import threading
import time
import urllib.parse


HTML = r'''<!doctype html>
<html><head><meta charset="utf-8"><title>CLIProxyAPI credentials</title>
<style>body{font:14px system-ui;margin:2rem;max-width:1100px}button{margin:.2rem;padding:.45rem .7rem}table{border-collapse:collapse;width:100%;margin-top:1rem}td,th{border:1px solid #ddd;padding:.45rem;text-align:left}pre{white-space:pre-wrap}.bad{color:#b00}.ok{color:#070}</style></head>
<body><h1>CLIProxyAPI credentials</h1>
<p>This panel is local-only. It syncs credential files to the VPS through SSH and shows redacted runtime status.</p>
<p><input id="files" type="file" multiple accept=".json"> <button onclick="upload()">Add and sync</button> <button onclick="sync()">Sync all</button> <button onclick="refreshAll()">Refresh all</button></p>
<p id="message"></p><table><thead><tr><th>Email</th><th>Provider</th><th>Status</th><th>Disabled</th><th>Expires</th><th>Quota</th><th>Actions</th></tr></thead><tbody id="rows"></tbody></table>
<script>
const msg=t=>document.querySelector('#message').textContent=t;
async function api(path, options={}) { const r=await fetch(path,options); const j=await r.json().catch(()=>({error:r.statusText})); if(!r.ok) throw Error(j.error||r.statusText); return j }
function esc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function quota(q){if(!q||typeof q!=='object')return ''; let s=[]; for(const [k,v] of Object.entries(q.signals||{}))s.push(`${k}=${v}`); if(q.exceeded)s.push(`exceeded until ${q.next_recover_at||'unknown'}`); return esc(s.join(', '))}
async function load(){try{const d=await api('/api/credentials'); const rows=document.querySelector('#rows'); rows.innerHTML=(d.files||[]).map(x=>`<tr><td>${esc(x.email||x.account||x.label||x.name)}</td><td>${esc(x.provider||x.type)}</td><td class="${x.status==='active'?'ok':'bad'}">${esc(x.status)} ${esc(x.status_message||'')}</td><td>${x.disabled?'yes':'no'}</td><td>${esc(x.access_token_expires_at||x.expired||x.token_expiry||'see auth refresh')}</td><td>${quota(x.quota)}</td><td><button onclick="toggle(${JSON.stringify(x.name)},${!x.disabled})">${x.disabled?'Enable':'Disable'}</button><button onclick="removeFile(${JSON.stringify(x.name)})">Delete</button></td></tr>`).join('');}catch(e){msg(e.message)}}
async function sync(){try{msg('Syncing local credential files...'); const d=await api('/api/sync',{method:'POST'}); msg(`Synced ${d.synced} files`); await load()}catch(e){msg(e.message)}}
async function upload(){const input=document.querySelector('#files'); if(!input.files.length)return; try{for(const f of input.files){const fd=new FormData();fd.append('file',f);await api('/api/upload',{method:'POST',body:fd})}msg(`Added ${input.files.length} files`);await sync()}catch(e){msg(e.message)}}
async function refreshAll(){try{msg('Refreshing credentials...');await api('/api/refresh',{method:'POST'});msg('Refresh requested');setTimeout(load,1500)}catch(e){msg(e.message)}}
async function toggle(name,disabled){try{await api('/api/credential/status',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name,disabled})});await load()}catch(e){msg(e.message)}}
async function removeFile(name){if(!confirm(`Delete ${name}?`))return;try{await api('/api/credential/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name})});await load()}catch(e){msg(e.message)}}
load();setInterval(load,10000);
</script></body></html>'''


class PanelState:
    def __init__(self, args: argparse.Namespace):
        self.remote = args.remote
        self.tunnel_port = args.tunnel_port
        self.remote_port = args.remote_port
        self.auth_dir = Path(args.auth_dir).expanduser().resolve()
        self.key_path = Path(args.management_key).expanduser().resolve()
        self.ssh: subprocess.Popen[str] | None = None
        self.synced: dict[str, str] = {}
        self.lock = threading.Lock()
        self.key = self.load_key()

    def load_key(self) -> str:
        self.key_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.key_path.exists():
            key = self.key_path.read_text().strip()
            if key:
                return key
        key = secrets.token_hex(32)
        self.key_path.write_text(key + "\n")
        os.chmod(self.key_path, 0o600)
        return key

    def run_ssh(self, command: str, input_data: bytes | None = None) -> bytes:
        p = subprocess.run(["ssh", "-o", "BatchMode=yes", self.remote, command], input=input_data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if p.returncode:
            raise RuntimeError(p.stderr.decode(errors="replace").strip() or "SSH command failed")
        return p.stdout

    def install_management_secret(self) -> None:
        # Keep the gateway's management listener loopback-only. The SSH tunnel
        # reaches it through 127.0.0.1 on the VPS, while an Internet request
        # remains forbidden even when the environment secret is present.
        env = f"MANAGEMENT_PASSWORD={self.key}\nMANAGEMENT_ALLOW_REMOTE=0\n"
        encoded = base64.b64encode(env.encode()).decode()
        command = (
            "set -eu; mkdir -p /mnt/tee-ram; "
            f"printf %s {sh_quote(encoded)} | base64 -d > /mnt/tee-ram/management.env; "
            "chmod 600 /mnt/tee-ram/management.env; "
            "systemctl restart cliproxyapi.service"
        )
        self.run_ssh(command)

    def start_tunnel(self) -> None:
        if self.ssh and self.ssh.poll() is None:
            return
        self.ssh = subprocess.Popen([
            "ssh", "-NT", "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=15",
            "-L", f"127.0.0.1:{self.tunnel_port}:127.0.0.1:{self.remote_port}", self.remote,
        ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.ssh.poll() is not None:
                error = self.ssh.stderr.read() if self.ssh.stderr else ""
                raise RuntimeError(error.strip() or "SSH tunnel exited")
            try:
                self.request("GET", "/v8/management/credentials")
                return
            except Exception:
                time.sleep(.2)
        raise RuntimeError("SSH management tunnel did not become ready")

    def request(self, method: str, path: str, body: bytes | None = None, content_type: str | None = None) -> tuple[int, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.tunnel_port, timeout=15)
        headers = {"X-Management-Key": self.key}
        if content_type:
            headers["Content-Type"] = content_type
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        data = response.read()
        status = response.status
        conn.close()
        if status >= 300:
            try:
                detail = json.loads(data).get("error", data.decode(errors="replace"))
            except Exception:
                detail = data.decode(errors="replace")
            raise RuntimeError(f"remote management HTTP {status}: {detail}")
        return status, data

    def credentials(self) -> dict:
        return json.loads(self.request("GET", "/v8/management/credentials")[1])

    def upload(self, name: str, data: bytes) -> None:
        boundary = "----cliproxy-panel-" + secrets.token_hex(12)
        payload = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\nContent-Type: application/json\r\n\r\n").encode() + data + f"\r\n--{boundary}--\r\n".encode()
        self.request("POST", "/v8/management/credentials", payload, f"multipart/form-data; boundary={boundary}")

    def sync(self) -> int:
        self.auth_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        count = 0
        for path in sorted(self.auth_dir.glob("*.json")):
            data = path.read_bytes()
            digest = hashlib.sha256(data).hexdigest()
            if self.synced.get(path.name) == digest:
                continue
            self.upload(path.name, data)
            self.synced[path.name] = digest
            count += 1
        return count

    def background_sync(self) -> None:
        while True:
            try:
                self.start_tunnel()
                self.sync()
            except Exception:
                pass
            time.sleep(30)


def sh_quote(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


class Handler(http.server.BaseHTTPRequestHandler):
    state: PanelState

    def log_message(self, fmt: str, *args: object) -> None:
        return

    def send_json(self, status: int, obj: object) -> None:
        data = json.dumps(obj, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        try:
            if self.path == "/":
                data = HTML.encode()
                self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data); return
            if self.path == "/api/credentials":
                self.send_json(200, self.state.credentials()); return
            self.send_json(404, {"error": "not found"})
        except Exception as exc:
            self.send_json(502, {"error": str(exc)})

    def do_POST(self) -> None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            data = self.rfile.read(length)
            if self.path == "/api/sync":
                self.state.start_tunnel(); self.send_json(200, {"synced": self.state.sync()}); return
            if self.path == "/api/refresh":
                self.state.start_tunnel(); self.state.request("POST", "/v8/management/credentials/refresh", b'{"all":true}', "application/json"); self.send_json(200, {"ok": True}); return
            if self.path == "/api/upload":
                content_type = self.headers.get("Content-Type", "")
                marker = "boundary="
                if marker not in content_type: raise RuntimeError("multipart upload required")
                boundary = content_type.split(marker, 1)[1].strip().encode()
                parts = data.split(b"--" + boundary)
                for part in parts:
                    if b"filename=\"" not in part: continue
                    header, payload = part.split(b"\r\n\r\n", 1)
                    name = header.split(b"filename=\"", 1)[1].split(b"\"", 1)[0].decode()
                    if not name.endswith(".json") or "/" in name or "\\" in name: raise RuntimeError("invalid credential filename")
                    payload = payload.rsplit(b"\r\n", 1)[0]
                    self.state.auth_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
                    (self.state.auth_dir / name).write_bytes(payload)
                    os.chmod(self.state.auth_dir / name, 0o600)
                self.state.start_tunnel(); self.send_json(200, {"ok": True}); return
            obj = json.loads(data or b"{}")
            self.state.start_tunnel()
            if self.path == "/api/credential/status":
                self.state.request("PATCH", "/v8/management/credentials/status", json.dumps(obj).encode(), "application/json")
            elif self.path == "/api/credential/delete":
                raw_name = str(obj.get("name", ""))
                name = urllib.parse.quote(raw_name, safe="")
                self.state.request("DELETE", "/v8/management/credentials?name=" + name)
                local_path = self.state.auth_dir / raw_name
                if local_path.parent == self.state.auth_dir and local_path.name == raw_name and local_path.suffix == ".json":
                    local_path.unlink(missing_ok=True)
                    self.state.synced.pop(raw_name, None)
            else:
                self.send_json(404, {"error": "not found"}); return
            self.send_json(200, {"ok": True})
        except Exception as exc:
            self.send_json(502, {"error": str(exc)})


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--remote", default="root@68.164.181.44")
    parser.add_argument("--tunnel-port", type=int, default=18317)
    parser.add_argument("--remote-port", type=int, default=8317)
    parser.add_argument("--auth-dir", default="/home/admin/Desktop/cliproxyapi_server/auths")
    parser.add_argument("--management-key", default="~/.config/cliproxy-panel/management.key")
    args = parser.parse_args()
    state = PanelState(args)
    state.install_management_secret()
    state.start_tunnel()
    state.sync()
    Handler.state = state
    threading.Thread(target=state.background_sync, daemon=True).start()
    http.server.ThreadingHTTPServer((args.bind, args.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
