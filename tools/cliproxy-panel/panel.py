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
import urllib.request


REGULAR_PANEL_ASSET_URL = "https://github.com/router-for-me/Cli-Proxy-API-Management-Center/releases/latest/download/management.html"
REGULAR_PANEL_BLOCKED_ROUTES = (
    "/config",
    "/plugins",
    "/plugin-pages",
    "/plugin-store",
    "/logs",
    "/routing",
    "/system",
    "/ai-providers",
    "/api-keys",
    "/quick-start",
)


HTML = r'''<!doctype html>
<html><head><meta charset="utf-8"><title>CLIProxyAPI credentials</title>
<style>body{font:14px system-ui;margin:2rem;max-width:1500px}button{margin:.2rem;padding:.4rem .65rem}input,select{padding:.4rem;margin:.2rem}table{border-collapse:collapse;width:100%;margin-top:1rem}td,th{border:1px solid #ddd;padding:.45rem;text-align:left;vertical-align:top}details{margin-top:.35rem}pre{white-space:pre-wrap;max-height:260px;overflow:auto;background:#f7f7f7;padding:.5rem}.bad{color:#b00}.ok{color:#070}.muted{color:#666;font-size:.9em}.wide{min-width:180px}.actions{min-width:330px}</style></head>
<body><h1>CLIProxyAPI credentials</h1>
<p>This panel is local-only. It syncs credential files to the VPS through SSH and uses the authenticated management API over the loopback tunnel.</p>
<p><input id="files" type="file" multiple accept=".json"> <button onclick="upload()">Add and sync</button> <button onclick="sync()">Sync all</button> <button onclick="refreshAll()">Refresh all</button> <button onclick="load()">Reload</button></p>
<p><select id="oauthProvider"><option value="codex">Codex</option><option value="claude">Claude</option><option value="antigravity">Antigravity</option><option value="kimi">Kimi</option><option value="xai">xAI</option><option value="devin">Devin</option><option value="copilot">Copilot</option><option value="meta">Meta</option><option value="google-ultra">Google Ultra</option></select><button onclick="startOAuth()">Add OAuth account</button> <button onclick="cancelOAuth()">Cancel OAuth</button> <span id="oauthState" class="muted"></span></p>
<p id="message"></p><table><thead><tr><th>Account</th><th>Provider</th><th>Status</th><th>Usage (runtime)</th><th>Expires / refresh</th><th>Quota</th><th class="actions">Auth actions</th></tr></thead><tbody id="rows"></tbody></table>
<script>
const msg=t=>document.querySelector('#message').textContent=t;
async function api(path, options={}) { const r=await fetch(path,options); const j=await r.json().catch(()=>({error:r.statusText})); if(!r.ok) throw Error(j.error||r.statusText); return j }
function esc(v){return String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function rowName(el){return el.closest('tr').dataset.name}
let credentialsByName=new Map();
function pct(x){const total=(Number(x.success)||0)+(Number(x.failed)||0); return total?((Number(x.success)||0)*100/total).toFixed(1)+'%':'—'}
function usage(x){const s=Number(x.success)||0,f=Number(x.failed)||0,t=s+f; const buckets=(x.recent_requests||[]).filter(b=>(Number(b.success)||0)+(Number(b.failed)||0)); const recent=buckets.slice(-3).map(b=>`${b.time}: ${b.success}/${b.failed}`).join(' · '); return `<b>${t}</b> requests<br><span class="ok">${s} success</span> / <span class="bad">${f} failed</span><br><b>${pct(x)}</b> success rate${recent?`<br><span class="muted">${esc(recent)}</span>`:''}`}
function quota(q){if(!q||typeof q!=='object')return ''; let s=[]; for(const [k,v] of Object.entries(q.signals||{}))s.push(`${k}=${v}`); if(q.exceeded)s.push(`exceeded until ${q.next_recover_at||'unknown'}`); return esc(s.join(', ')||'no observation')}
function expiry(x){let a=x.access_token_expires_at||'unknown';let r=x.next_refresh_after?`<br>next refresh ${x.next_refresh_after}`:'';return esc(a)+r}
async function load(){try{const d=await api('/api/credentials'); credentialsByName=new Map((d.files||[]).map(x=>[x.name,x])); const rows=document.querySelector('#rows'); rows.innerHTML=(d.files||[]).map(x=>{const n=esc(x.name); return `<tr data-name="${n}"><td class="wide"><b>${esc(x.email||x.account||x.label||x.name)}</b><br><span class="muted">${n}</span><details><summary>Details</summary><pre>${esc(JSON.stringify({auth_index:x.auth_index,account_type:x.account_type,oauth_provider:x.oauth_provider,renewal_state:x.renewal_state,recovery_stage:x.recovery_stage,quota_blocked:x.quota_blocked,model_quotas:x.model_quotas||{},recent_requests:x.recent_requests||[]},null,2))}</pre></details></td><td>${esc(x.provider||x.type)}${x.oauth_provider?`<br><span class="muted">OAuth: ${esc(x.oauth_provider)}</span>`:''}</td><td class="${x.status==='active'&&!x.disabled?'ok':'bad'}"><b>${esc(x.status)}</b>${x.disabled?' (disabled)':''}<br>${esc(x.status_message||'')}${x.requires_sign_in?'<br>sign-in required':''}</td><td>${usage(x)}</td><td>${expiry(x)}</td><td>${quota(x.quota)}${x.model_quotas&&Object.keys(x.model_quotas).length?`<details><summary>Model quotas</summary><pre>${esc(JSON.stringify(x.model_quotas,null,2))}</pre></details>`:''}</td><td class="actions"><button onclick="toggle(this,${!x.disabled})">${x.disabled?'Enable':'Disable'}</button><button onclick="refreshOne(this)">Refresh</button><button onclick="verifyOne(this)">Verify</button><button onclick="reauth(this)">Re-auth</button><button onclick="models(this)">Models</button><button onclick="fetchQuota(this)">Fetch quota</button><button onclick="resetQuota(this)">Reset quota</button><button onclick="editFields(this)">Edit fields</button><button onclick="downloadCredential(this)">Download</button>${String(x.provider||x.type).toLowerCase()==='codex'?`<button onclick="siwcStatus(this)">SIWC status</button><button onclick="siwcBind(this)">Bind SIWC</button>`:''}<button onclick="removeFile(this)">Delete</button></td></tr>`}).join('');}catch(e){msg(e.message)}}
async function sync(){try{msg('Syncing local credential files...'); const d=await api('/api/sync',{method:'POST'}); msg(`Synced ${d.synced} files`); await load()}catch(e){msg(e.message)}}
async function upload(){const input=document.querySelector('#files'); if(!input.files.length)return; try{for(const f of input.files){const fd=new FormData();fd.append('file',f);await api('/api/upload',{method:'POST',body:fd})}msg(`Added ${input.files.length} files`);await sync()}catch(e){msg(e.message)}}
async function refreshAll(){try{msg('Refreshing credentials...');await api('/api/refresh',{method:'POST'});msg('Refresh requested');setTimeout(load,1500)}catch(e){msg(e.message)}}
async function toggle(el,disabled){const name=rowName(el);try{await api('/api/credential/status',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name,disabled})});await load()}catch(e){msg(e.message)}}
async function refreshOne(el){try{msg('Refreshing '+rowName(el));await api('/api/credential/refresh',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:rowName(el)})});await load()}catch(e){msg(e.message)}}
async function verifyOne(el){const name=rowName(el);if(!confirm(`Run a minimal verification request for ${name}?`))return;try{msg('Verifying '+name);const r=await api('/api/credential/verify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name})});msg(r.verified?'Verification passed':'Verification finished without a verified result');await load()}catch(e){msg(e.message)}}
async function models(el){try{const r=await api('/api/credential/models?name='+encodeURIComponent(rowName(el)));alert(JSON.stringify(r.models||[],null,2))}catch(e){msg(e.message)}}
async function fetchQuota(el){const name=rowName(el);try{const r=await api('/api/credential/quota',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name})});alert(JSON.stringify(r,null,2));await load()}catch(e){if(e.message.includes('501')&&confirm('This provider has no active quota plugin. Run a minimal account-pinned verification to refresh cached quota headers?')){try{const r=await api('/api/credential/verify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name})});alert(JSON.stringify({status:'quota observations refreshed from verification',verified:r.verified,quota:r.credential?.quota,model_quotas:r.credential?.model_quotas},null,2));await load()}catch(v){msg(v.message)}}else{msg(e.message)}}}
async function resetQuota(el){const name=rowName(el);if(!confirm(`Reset routing quota state for ${name}?`))return;try{const r=await api('/api/credential/quota/reset',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name})});msg(r.message||'Quota reset');await load()}catch(e){msg(e.message)}}
async function editFields(el){const name=rowName(el);const x=credentialsByName.get(name)||{};const initial={note:x.note||'',priority:x.priority??null,weight:x.weight??null,request_retry:x.request_retry??null,websockets:x.websockets??null,http_to_websockets:x.http_to_websockets??null,proxy_url:x.proxy_url??null,excluded_models:x.excluded_models??null,model_aliases:x.model_aliases??null,headers:x.headers??null};const raw=prompt('Edit credential fields as JSON. Use null to clear a field.',JSON.stringify(initial));if(raw===null)return;let fields;try{fields=JSON.parse(raw)}catch(e){msg('Invalid JSON: '+e.message);return}if(!fields||Array.isArray(fields)||typeof fields!=='object'){msg('Fields must be a JSON object');return}fields.name=name;try{await api('/api/credential/fields',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(fields)});await load()}catch(e){msg(e.message)}}
async function downloadCredential(el){try{const r=await fetch('/api/credential/download?name='+encodeURIComponent(rowName(el)));if(!r.ok)throw Error((await r.text())||r.statusText);const blob=await r.blob();const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download=rowName(el);a.click();URL.revokeObjectURL(a.href)}catch(e){msg(e.message)}}
async function siwcStatus(el){try{const r=await api('/api/siwc/status?name='+encodeURIComponent(rowName(el)));alert(JSON.stringify(r,null,2))}catch(e){msg(e.message)}}
async function siwcBind(el){const name=rowName(el);if(!confirm(`Start SIWC binding for ${name}?`))return;try{const r=await api('/api/siwc/bind',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name})});if(r.url)window.open(r.url,'_blank','noopener');msg('SIWC authorization opened. Complete it, then reload.')}catch(e){msg(e.message)}}
let oauthPollTimer;
let oauthStateValue='';
async function runOAuth(body,label){try{const r=await api('/api/oauth/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});oauthStateValue=r.state;document.querySelector('#oauthState').textContent=label+' state '+r.state; if(r.url)window.open(r.url,'_blank','noopener'); clearInterval(oauthPollTimer);oauthPollTimer=setInterval(async()=>{try{const s=await api('/api/oauth/status?state='+encodeURIComponent(r.state));if(s.status==='ok'&&(s.auth_id||s.saved||s.adopted)){clearInterval(oauthPollTimer);document.querySelector('#oauthState').textContent=label+' completed';await load()}else if(s.status==='error'){clearInterval(oauthPollTimer);document.querySelector('#oauthState').textContent=label+' error: '+(s.error||'unknown')}}catch(e){clearInterval(oauthPollTimer);document.querySelector('#oauthState').textContent=e.message}},2000)}catch(e){msg(e.message)}}
async function startOAuth(){await runOAuth({provider:document.querySelector('#oauthProvider').value},'OAuth')}
async function reauth(el){const name=rowName(el);const x=credentialsByName.get(name)||{};await runOAuth({provider:x.oauth_provider||x.provider||x.type,name},'Re-auth')}
async function cancelOAuth(){if(!oauthStateValue){msg('No OAuth session is active');return}try{clearInterval(oauthPollTimer);await api('/api/oauth/cancel',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({state:oauthStateValue})});document.querySelector('#oauthState').textContent='OAuth cancelled';oauthStateValue=''}catch(e){msg(e.message)}}
async function removeFile(el){const name=rowName(el);if(!confirm(`Delete ${name} locally and remotely?`))return;try{await api('/api/credential/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name})});await load()}catch(e){msg(e.message)}}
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

    def management_asset_path(self) -> Path:
        path = Path(os.environ.get("CLIPROXY_PANEL_ASSET", "~/.cache/cliproxy-panel/management.html")).expanduser()
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not path.exists() or path.stat().st_size < 100000:
            request = urllib.request.Request(REGULAR_PANEL_ASSET_URL, headers={"User-Agent": "CLIProxyAPI-local-panel"})
            with urllib.request.urlopen(request, timeout=30) as response:
                data = response.read(50 << 20)
            if not data.startswith(b"<!doctype html") and not data.startswith(b"<html"):
                raise RuntimeError("management panel download was not HTML")
            path.write_bytes(data)
            os.chmod(path, 0o600)
        return path

    def management_html(self) -> bytes:
        html = self.management_asset_path().read_text(encoding="utf-8", errors="replace")
        restriction = r'''
<style id="cliproxy-local-restrictions">
a[href="/config"],a[href^="/config/"],a[href="/plugins"],a[href^="/plugins/"],a[href^="/plugin-pages"],a[href="/plugin-store"],a[href="/logs"],a[href="/routing"],a[href^="/routing/"],a[href="/system"],a[href="/ai-providers"],a[href="/api-keys"],a[href^="/quick-start"]{display:none!important}
</style>
<script id="cliproxy-local-restrictions-script">
(function(){const blocked=['/config','/plugins','/plugin-pages','/plugin-store','/logs','/routing','/system','/ai-providers','/api-keys','/quick-start'];
function hidden(path){return blocked.some(x=>path===x||path.startsWith(x+'/'))}
function scrub(){document.querySelectorAll('a[href]').forEach(a=>{try{if(hidden(new URL(a.href,location.href).pathname)){const item=a.closest('li')||a.parentElement||a;item.style.display='none'}}catch{}});if(location.pathname==='/'||location.pathname==='/management.html'||hidden(location.pathname)){history.replaceState({},'', '/auth-files')}}
document.addEventListener('DOMContentLoaded',scrub);new MutationObserver(scrub).observe(document.documentElement,{subtree:true,childList:true});scrub();})();
</script>
'''
        marker = "</head>"
        if marker in html:
            return html.replace(marker, restriction + marker, 1).encode()
        return (restriction + html).encode()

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
            "-L", f"127.0.0.1:{self.tunnel_port}:127.0.0.1:{self.remote_port}",
            "-L", "127.0.0.1:1455:127.0.0.1:1455", self.remote,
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
        status, data, _ = self.request_raw(method, path, body, content_type)
        if status >= 300:
            try:
                detail = json.loads(data).get("error", data.decode(errors="replace"))
            except Exception:
                detail = data.decode(errors="replace")
            raise RuntimeError(f"remote management HTTP {status}: {detail}")
        return status, data

    def request_raw(self, method: str, path: str, body: bytes | None = None, content_type: str | None = None) -> tuple[int, bytes, dict[str, str]]:
        conn = http.client.HTTPConnection("127.0.0.1", self.tunnel_port, timeout=15)
        headers = {"X-Management-Key": self.key}
        if content_type:
            headers["Content-Type"] = content_type
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        data = response.read()
        status = response.status
        response_headers = {key.lower(): value for key, value in response.getheaders()}
        conn.close()
        return status, data, response_headers

    def credentials(self) -> dict:
        return json.loads(self.request("GET", "/v8/management/credentials")[1])

    def json_request(self, method: str, path: str, value: object | None = None) -> dict:
        body = None if value is None else json.dumps(value).encode()
        _, data = self.request(method, path, body, "application/json" if body is not None else None)
        parsed = json.loads(data)
        return parsed if isinstance(parsed, dict) else {"value": parsed}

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

    @staticmethod
    def management_path_allowed(method: str, path: str, body: bytes) -> bool:
        method = method.upper()
        if path == "/v8/management/config" or path.startswith("/v8/management/config/"):
            return method == "GET" and path == "/v8/management/config"
        if path == "/v8/management/credentials" or path.startswith("/v8/management/credentials/"):
            return True
        if path == "/v8/management/oauth" or path.startswith("/v8/management/oauth/"):
            return True
        if path == "/v8/management/routing/cooldown/reset":
            return method == "POST"
        if path == "/v8/management/server/server-id":
            return method == "GET"
        if path == "/v8/management/models/refresh":
            return method == "POST"
        if path.startswith("/v8/management/routing/model-definitions/"):
            return method == "GET"
        if path == "/v8/management/requests/api-call" and method == "POST":
            try:
                request = json.loads(body or b"{}")
                target = urllib.parse.urlsplit(str(request.get("url", "")))
                if target.scheme != "https":
                    return False
                host = target.hostname.lower() if target.hostname else ""
                quota_paths = (
                    (host == "chatgpt.com" and target.path.startswith("/backend-api/wham/")),
                    (host == "chatgpt.com" and target.path == "/backend-api/subscriptions"),
                    (host in {"api.kimi.com", "api.kimi.ai"} and target.path.startswith("/coding/v1/usages")),
                    (host == "cli-chat-proxy.grok.com" and target.path.startswith("/v1/billing")),
                    (host == "api.x.ai" and (target.path.startswith("/v1/me") or target.path.startswith("/v1/settings"))),
                )
                return any(quota_paths)
            except Exception:
                return False
        return False

    @staticmethod
    def redact_config(value: object, key: str = "") -> object:
        lowered = key.lower().replace("-", "_")
        sensitive = ("secret", "password", "token", "api_key", "apikey", "private_key", "access_key")
        if any(part in lowered for part in sensitive) or lowered in {"keys", "headers"}:
            if isinstance(value, list):
                return []
            if isinstance(value, dict):
                return {}
            return ""
        if isinstance(value, dict):
            return {str(k): Handler.redact_config(v, str(k)) for k, v in value.items()}
        if isinstance(value, list):
            return [Handler.redact_config(v, key) for v in value]
        return value

    def proxy_management(self, method: str, parsed: urllib.parse.SplitResult, body: bytes) -> None:
        path = parsed.path
        if path == "/v8/management/config" and urllib.parse.parse_qs(parsed.query).get("raw", [""])[0].lower() in {"1", "true", "yes"}:
            self.send_json(403, {"error": "Raw configuration is disabled in the local panel"})
            return
        if not self.management_path_allowed(method, path, body):
            self.send_json(403, {"error": "This management operation is disabled in the local panel"})
            return
        remote_path = path + (("?" + parsed.query) if parsed.query else "")
        content_type = self.headers.get("Content-Type")
        status, data, headers = self.state.request_raw(method, remote_path, body, content_type)
        if path == "/v8/management/config" and method.upper() == "GET" and status < 300:
            try:
                data = json.dumps(self.redact_config(json.loads(data))).encode()
                headers["content-type"] = "application/json"
            except Exception:
                self.send_json(403, {"error": "Raw configuration is disabled in the local panel"})
                return
        self.send_response(status)
        for key in ("content-type", "etag", "content-disposition", "location", "x-cpa-server-id"):
            if key in headers:
                self.send_header(key, headers[key])
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        try:
            parsed = urllib.parse.urlsplit(self.path)
            if parsed.path in {"/", "/management.html"}:
                data = self.state.management_html()
                self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data); return
            if parsed.path == "/simple":
                data = HTML.encode()
                self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data); return
            if parsed.path.startswith("/v8/management/"):
                self.proxy_management("GET", parsed, b""); return
            if parsed.path == "/api/credentials":
                self.send_json(200, self.state.credentials()); return
            if parsed.path == "/api/credential/models":
                name = urllib.parse.parse_qs(parsed.query).get("name", [""])[0]
                _, data = self.state.request("GET", "/v8/management/credentials/models?name=" + urllib.parse.quote(name, safe=""))
                self.send_json(200, json.loads(data)); return
            if parsed.path == "/api/credential/download":
                name = urllib.parse.parse_qs(parsed.query).get("name", [""])[0]
                if not name.endswith(".json") or "/" in name or "\\" in name:
                    raise RuntimeError("invalid credential filename")
                _, data = self.state.request("GET", "/v8/management/credentials/download?name=" + urllib.parse.quote(name, safe=""))
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Disposition", f'attachment; filename="{name}"'); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data); return
            if parsed.path == "/api/oauth/status":
                state = urllib.parse.parse_qs(parsed.query).get("state", [""])[0]
                _, data = self.state.request("GET", "/v8/management/oauth/status?state=" + urllib.parse.quote(state, safe=""))
                self.send_json(200, json.loads(data)); return
            if parsed.path == "/api/siwc/status":
                query = urllib.parse.urlencode(urllib.parse.parse_qs(parsed.query), doseq=True)
                _, data = self.state.request("GET", "/v8/management/credentials/siwc/status?" + query)
                self.send_json(200, json.loads(data)); return
            self.send_json(404, {"error": "not found"})
        except Exception as exc:
            self.send_json(502, {"error": str(exc)})

    def do_POST(self) -> None:
        try:
            parsed = urllib.parse.urlsplit(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            data = self.rfile.read(length)
            if parsed.path.startswith("/v8/management/"):
                self.proxy_management("POST", parsed, data); return
            if parsed.path == "/api/sync":
                self.state.start_tunnel(); self.send_json(200, {"synced": self.state.sync()}); return
            if parsed.path == "/api/refresh":
                self.state.start_tunnel(); self.state.request("POST", "/v8/management/credentials/refresh", b'{"all":true}', "application/json"); self.send_json(200, {"ok": True}); return
            if parsed.path == "/api/upload":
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
            if parsed.path == "/api/credential/status":
                self.state.request("PATCH", "/v8/management/credentials/status", json.dumps(obj).encode(), "application/json")
            elif parsed.path == "/api/credential/delete":
                raw_name = str(obj.get("name", ""))
                name = urllib.parse.quote(raw_name, safe="")
                self.state.request("DELETE", "/v8/management/credentials?name=" + name)
                local_path = self.state.auth_dir / raw_name
                if local_path.parent == self.state.auth_dir and local_path.name == raw_name and local_path.suffix == ".json":
                    local_path.unlink(missing_ok=True)
                    self.state.synced.pop(raw_name, None)
            elif parsed.path == "/api/credential/refresh":
                self.state.request("POST", "/v8/management/credentials/refresh", json.dumps(obj).encode(), "application/json")
            elif parsed.path == "/api/credential/verify":
                self.state.request("POST", "/v8/management/credentials/verify", json.dumps(obj).encode(), "application/json")
            elif parsed.path == "/api/credential/fields":
                self.state.request("PATCH", "/v8/management/credentials/fields", json.dumps(obj).encode(), "application/json")
            elif parsed.path == "/api/credential/quota":
                name = str(obj.get("name", ""))
                creds = self.state.credentials().get("files", [])
                match = next((x for x in creds if x.get("name") == name), {})
                payload = {"auth_index": match.get("auth_index", ""), "provider": match.get("provider", "")}
                _, response = self.state.request("POST", "/v0/management/quota/fetch", json.dumps(payload).encode(), "application/json")
                self.send_json(200, json.loads(response)); return
            elif parsed.path == "/api/credential/quota/reset":
                name = str(obj.get("name", ""))
                creds = self.state.credentials().get("files", [])
                match = next((x for x in creds if x.get("name") == name), {})
                payload = {"auth_index": match.get("auth_index", ""), "provider": match.get("provider", "")}
                self.state.request("POST", "/v8/management/routing/cooldown/reset", json.dumps({"auth_index": payload["auth_index"]}).encode(), "application/json")
            elif parsed.path == "/api/oauth/start":
                provider = str(obj.get("provider", "")).strip()
                if not provider or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for ch in provider):
                    raise RuntimeError("invalid OAuth provider")
                _, response = self.state.request("POST", "/v8/management/oauth/auth-url?provider=" + urllib.parse.quote(provider, safe="") + "&is_webui=true", json.dumps(obj).encode(), "application/json")
                self.send_json(200, json.loads(response)); return
            elif parsed.path == "/api/oauth/cancel":
                state = urllib.parse.quote(str(obj.get("state", "")), safe="")
                self.state.request("DELETE", "/v8/management/oauth/session?state=" + state)
            elif parsed.path == "/api/siwc/bind":
                self.state.request("POST", "/v8/management/oauth/siwc/bind", json.dumps(obj).encode(), "application/json")
            else:
                self.send_json(404, {"error": "not found"}); return
            self.send_json(200, {"ok": True})
        except Exception as exc:
            self.send_json(502, {"error": str(exc)})

    def do_PUT(self) -> None:
        self.do_management_mutation("PUT")

    def do_PATCH(self) -> None:
        self.do_management_mutation("PATCH")

    def do_DELETE(self) -> None:
        self.do_management_mutation("DELETE")

    def do_management_mutation(self, method: str) -> None:
        try:
            parsed = urllib.parse.urlsplit(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            if parsed.path.startswith("/v8/management/"):
                self.proxy_management(method, parsed, body); return
            self.send_json(404, {"error": "not found"})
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
