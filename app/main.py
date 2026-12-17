import hmac
import json
import os
import secrets
import shutil
from pathlib import Path
from typing import Any

import yaml
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, PlainTextResponse
from pydantic import BaseModel

DATA_DIR = Path(os.getenv("DATA_DIR", "/app/data"))
SEED_DIR = Path(os.getenv("SEED_DIR", "/app/seed"))
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin123")
DEFAULT_SUB_TOKEN = os.getenv("DEFAULT_SUB_TOKEN", "")
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "").rstrip("/")

NODES_FILE = DATA_DIR / "nodes.json"
RULES_FILE = DATA_DIR / "rules.txt"
SETTINGS_FILE = DATA_DIR / "settings.json"

SESSION_SECRET = secrets.token_hex(32)
ACTIVE_SESSIONS: set[str] = set()

app = FastAPI(title="Clash Sub Manager")


def init_data() -> None:
    """Initialize persistent data files from seed directory on first boot."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not NODES_FILE.exists():
        seed_nodes = SEED_DIR / "nodes.json"
        if seed_nodes.exists():
            shutil.copy2(seed_nodes, NODES_FILE)
        else:
            NODES_FILE.write_text("[]", encoding="utf-8")

    if not RULES_FILE.exists():
        seed_rules = SEED_DIR / "rules.txt"
        if seed_rules.exists():
            shutil.copy2(seed_rules, RULES_FILE)
        else:
            RULES_FILE.write_text("MATCH,🚀 节点选择\n", encoding="utf-8")

    if not SETTINGS_FILE.exists():
        token = DEFAULT_SUB_TOKEN or secrets.token_hex(16)
        default_settings = {
            "sub_token": token,
            "port": 7890,
            "socks_port": 7891,
            "allow_lan": True,
            "mode": "rule",
            "log_level": "info",
            "external_controller": ":9090",
        }
        SETTINGS_FILE.write_text(
            json.dumps(default_settings, indent=2, ensure_ascii=False),
            encoding="utf-8",
        )


init_data()


def load_nodes() -> list[dict[str, Any]]:
    return json.loads(NODES_FILE.read_text(encoding="utf-8"))


def save_nodes(nodes: list[dict[str, Any]]) -> None:
    NODES_FILE.write_text(
        json.dumps(nodes, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def load_settings() -> dict[str, Any]:
    return json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))


def save_settings(settings: dict[str, Any]) -> None:
    SETTINGS_FILE.write_text(
        json.dumps(settings, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def load_rules() -> list[str]:
    lines = RULES_FILE.read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]


def is_authenticated(request: Request) -> bool:
    cookie = request.cookies.get("csm_session", "")
    if cookie and cookie in ACTIVE_SESSIONS:
        return True
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        token = auth[7:].strip()
        if hmac.compare_digest(token, ADMIN_PASSWORD):
            return True
    return False


def require_auth(request: Request) -> None:
    if not is_authenticated(request):
        raise HTTPException(status_code=401, detail="Unauthorized")


def build_clash_yaml() -> str:
    """Assemble full Clash/Mihomo YAML from enabled nodes, proxy groups, and rules."""
    settings = load_settings()
    nodes = load_nodes()
    enabled_proxies = [n["config"] for n in nodes if n.get("enabled", True)]
    node_names = [p["name"] for p in enabled_proxies] or ["DIRECT"]

    proxy_groups = [
        {
            "name": "🚀 节点选择",
            "type": "select",
            "proxies": ["♻️ 自动选择", "DIRECT", *node_names],
        },
        {
            "name": "♻️ 自动选择",
            "type": "url-test",
            "url": "http://www.gstatic.com/generate_204",
            "interval": 300,
            "tolerance": 50,
            "proxies": list(node_names),
        },
        {
            "name": "🌍 国外媒体",
            "type": "select",
            "proxies": ["🚀 节点选择", "♻️ 自动选择", "🎯 全球直连", *node_names],
        },
        {
            "name": "📲 电报信息",
            "type": "select",
            "proxies": ["🚀 节点选择", "🎯 全球直连", *node_names],
        },
        {
            "name": "Ⓜ️ 微软服务",
            "type": "select",
            "proxies": ["🎯 全球直连", "🚀 节点选择", *node_names],
        },
        {
            "name": "🍎 苹果服务",
            "type": "select",
            "proxies": ["🚀 节点选择", "🎯 全球直连", *node_names],
        },
        {
            "name": "📢 谷歌FCM",
            "type": "select",
            "proxies": ["🚀 节点选择", "🎯 全球直连", "♻️ 自动选择", *node_names],
        },
        {
            "name": "🎯 全球直连",
            "type": "select",
            "proxies": ["DIRECT", "🚀 节点选择", "♻️ 自动选择"],
        },
        {
            "name": "🛑 全球拦截",
            "type": "select",
            "proxies": ["REJECT", "DIRECT"],
        },
        {
            "name": "🍃 应用净化",
            "type": "select",
            "proxies": ["REJECT", "DIRECT"],
        },
        {
            "name": "🐟 漏网之鱼",
            "type": "select",
            "proxies": ["🚀 节点选择", "🎯 全球直连", "♻️ 自动选择", *node_names],
        },
    ]

    config: dict[str, Any] = {
        "port": settings.get("port", 7890),
        "socks-port": settings.get("socks_port", 7891),
        "allow-lan": settings.get("allow_lan", True),
        "mode": settings.get("mode", "rule"),
        "log-level": settings.get("log_level", "info"),
        "external-controller": settings.get("external_controller", ":9090"),
        "disable-keep-alive": False,
        "keep-alive-idle": 15,
        "keep-alive-interval": 10,
        "tcp-concurrent": True,
        "sniffer": {
            "enable": True,
            "force-dns-mapping": True,
            "parse-pure-ip": True,
            "override-destination": True,
            "sniff": {
                "HTTP": {"ports": [80, "8080-8880"]},
                "TLS": {"ports": [443, 8443]},
            },
        },
        "dns": {
            "enable": True,
            "enhanced-mode": "fake-ip",
            "nameserver": ["119.29.29.29", "223.5.5.5"],
            "fallback": [
                "8.8.8.8",
                "1.1.1.1",
                "tls://1.0.0.1:853",
                "tls://dns.google:853",
            ],
            "direct-nameserver-follow-policy": True,
            "nameserver-policy": {
                "+.huitun.com": ["192.10.1.1"],
            },
            "fake-ip-filter": [
                "dns.weixin.qq.com.cn",
                "*.weixin.qq.com",
                "*.wechat.com",
                "*.qpic.cn",
                "*.servicewechat.com",
                "aicode.googleapis.com",
                "daily-cloudcode-pa.googleapis.com",
                "cloudcode-pa.googleapis.com",
                "generativelanguage.googleapis.com",
                "*.googleapis.com",
            ],
        },
        "proxies": enabled_proxies,
        "proxy-groups": proxy_groups,
        "rules": load_rules(),
    }

    return yaml.safe_dump(config, allow_unicode=True, sort_keys=False)


class LoginReq(BaseModel):
    password: str


class NodeReq(BaseModel):
    name: str
    enabled: bool = True
    raw_yaml: str


class NodeToggleReq(BaseModel):
    enabled: bool | None = None
    name: str | None = None
    raw_yaml: str | None = None


class RulesUpdateReq(BaseModel):
    content: str


class RulePrependReq(BaseModel):
    rule: str


class SettingsUpdateReq(BaseModel):
    port: int | None = None
    socks_port: int | None = None
    allow_lan: bool | None = None
    mode: str | None = None


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/api/login")
def login(body: LoginReq, response: Response) -> dict[str, bool]:
    if not hmac.compare_digest(body.password, ADMIN_PASSWORD):
        raise HTTPException(status_code=401, detail="Invalid password")
    sess = secrets.token_hex(24)
    ACTIVE_SESSIONS.add(sess)
    response.set_cookie("csm_session", sess, httponly=True, samesite="lax", max_age=86400 * 30)
    return {"ok": True}


@app.post("/api/logout")
def logout(request: Request, response: Response) -> dict[str, bool]:
    cookie = request.cookies.get("csm_session", "")
    ACTIVE_SESSIONS.discard(cookie)
    response.delete_cookie("csm_session")
    return {"ok": True}


@app.get("/sub/{token}")
@app.get("/sub/{token}.yaml")
def get_subscription(token: str) -> Response:
    settings = load_settings()
    expected = settings.get("sub_token", "")
    if not expected or not hmac.compare_digest(token, expected):
        raise HTTPException(status_code=404, detail="Not found")
    yaml_text = build_clash_yaml()
    return Response(
        content=yaml_text,
        media_type="text/yaml; charset=utf-8",
        headers={
            "profile-update-interval": "24",
            "content-disposition": "inline; filename=clash.yaml",
        },
    )


@app.get("/api/state")
def get_state(request: Request) -> dict[str, Any]:
    require_auth(request)
    settings = load_settings()
    nodes = [
        {
            **n,
            "raw_yaml": yaml.safe_dump(
                {k: v for k, v in n["config"].items() if k != "name"},
                allow_unicode=True,
                sort_keys=False,
            ),
        }
        for n in load_nodes()
    ]
    rules = load_rules()
    base = PUBLIC_BASE_URL or str(request.base_url).rstrip("/")
    sub_url = f"{base}/sub/{settings['sub_token']}.yaml"
    return {
        "nodes": nodes,
        "rules_count": len(rules),
        "settings": settings,
        "sub_url": sub_url,
    }


@app.post("/api/nodes")
def add_node(request: Request, body: NodeReq) -> dict[str, Any]:
    require_auth(request)
    try:
        parsed = yaml.safe_load(body.raw_yaml)
    except yaml.YAMLError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid YAML: {exc}") from exc

    if isinstance(parsed, list) and len(parsed) == 1:
        parsed = parsed[0]
    if not isinstance(parsed, dict) or "server" not in parsed or "type" not in parsed:
        raise HTTPException(status_code=400, detail="Node YAML must be a Clash proxy object with 'type' and 'server'")

    parsed["name"] = body.name.strip() or parsed.get("name", "Unnamed Node")
    nodes = load_nodes()
    node_id = secrets.token_hex(6)
    node = {
        "id": node_id,
        "name": parsed["name"],
        "enabled": body.enabled,
        "config": parsed,
    }
    nodes.append(node)
    save_nodes(nodes)
    return node


@app.put("/api/nodes/{node_id}")
def update_node(request: Request, node_id: str, body: NodeToggleReq) -> dict[str, Any]:
    require_auth(request)
    nodes = load_nodes()
    for node in nodes:
        if node["id"] == node_id:
            if body.enabled is not None:
                node["enabled"] = body.enabled
            if body.raw_yaml is not None:
                try:
                    parsed = yaml.safe_load(body.raw_yaml)
                except yaml.YAMLError as exc:
                    raise HTTPException(status_code=400, detail=f"Invalid YAML: {exc}") from exc
                if isinstance(parsed, list) and len(parsed) == 1:
                    parsed = parsed[0]
                if not isinstance(parsed, dict):
                    raise HTTPException(status_code=400, detail="Invalid proxy YAML object")
                if body.name:
                    parsed["name"] = body.name.strip()
                node["config"] = parsed
                node["name"] = parsed.get("name", node["name"])
            elif body.name is not None:
                node["name"] = body.name.strip()
                node["config"]["name"] = node["name"]
            save_nodes(nodes)
            return node
    raise HTTPException(status_code=404, detail="Node not found")


@app.delete("/api/nodes/{node_id}")
def delete_node(request: Request, node_id: str) -> dict[str, bool]:
    require_auth(request)
    nodes = load_nodes()
    new_nodes = [n for n in nodes if n["id"] != node_id]
    if len(new_nodes) == len(nodes):
        raise HTTPException(status_code=404, detail="Node not found")
    save_nodes(new_nodes)
    return {"ok": True}


@app.get("/api/rules")
def get_rules(request: Request) -> dict[str, str]:
    require_auth(request)
    return {"content": RULES_FILE.read_text(encoding="utf-8")}


@app.put("/api/rules")
def update_rules(request: Request, body: RulesUpdateReq) -> dict[str, int]:
    require_auth(request)
    RULES_FILE.write_text(body.content.rstrip() + "\n", encoding="utf-8")
    return {"count": len(load_rules())}


@app.post("/api/rules/prepend")
def prepend_rule(request: Request, body: RulePrependReq) -> dict[str, int]:
    require_auth(request)
    rule = body.rule.strip().lstrip("- ").strip()
    if not rule:
        raise HTTPException(status_code=400, detail="Rule cannot be empty")
    current = RULES_FILE.read_text(encoding="utf-8")
    RULES_FILE.write_text(rule + "\n" + current, encoding="utf-8")
    return {"count": len(load_rules())}


@app.post("/api/token/rotate")
def rotate_token(request: Request) -> dict[str, str]:
    require_auth(request)
    settings = load_settings()
    settings["sub_token"] = secrets.token_hex(16)
    save_settings(settings)
    base = PUBLIC_BASE_URL or str(request.base_url).rstrip("/")
    return {"sub_token": settings["sub_token"], "sub_url": f"{base}/sub/{settings['sub_token']}.yaml"}


@app.put("/api/settings")
def update_settings(request: Request, body: SettingsUpdateReq) -> dict[str, Any]:
    require_auth(request)
    settings = load_settings()
    if body.port is not None:
        settings["port"] = body.port
    if body.socks_port is not None:
        settings["socks_port"] = body.socks_port
    if body.allow_lan is not None:
        settings["allow_lan"] = body.allow_lan
    if body.mode is not None:
        settings["mode"] = body.mode
    save_settings(settings)
    return settings


@app.get("/api/preview", response_class=PlainTextResponse)
def preview_yaml(request: Request) -> str:
    require_auth(request)
    return build_clash_yaml()


HTML_PAGE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Clash 订阅与规则管理</title>
  <style>
    :root { --bg:#0f172a; --card:#1e293b; --border:#334155; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --danger:#ef4444; }
    * { box-sizing: border-box; }
    body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); }
    .wrap { max-width:1100px; margin:0 auto; padding:24px 16px 60px; }
    h1 { font-size:22px; margin:0 0 16px; display:flex; align-items:center; justify-content:space-between; }
    .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; margin-bottom:16px; }
    .row { display:flex; gap:10px; flex-wrap:wrap; align-items:center; }
    input, textarea, select { background:#0b1220; color:var(--text); border:1px solid var(--border); border-radius:8px; padding:8px 12px; font-size:14px; }
    textarea { width:100%; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:13px; line-height:1.5; }
    button { background:var(--accent); color:#0f172a; border:none; border-radius:8px; padding:8px 14px; font-weight:600; cursor:pointer; font-size:13px; }
    button.sec { background:#334155; color:var(--text); }
    button.danger { background:var(--danger); color:#fff; }
    button.ok { background:var(--ok); color:#052e16; }
    .tabs { display:flex; gap:8px; margin-bottom:16px; }
    .tab { background:var(--card); color:var(--muted); border:1px solid var(--border); }
    .tab.active { background:var(--accent); color:#0f172a; border-color:var(--accent); }
    .node-item { display:flex; justify-content:space-between; align-items:center; padding:12px; border:1px solid var(--border); border-radius:8px; margin-bottom:8px; background:#0b1220; gap:12px; }
    .badge { font-size:12px; padding:2px 8px; border-radius:999px; background:#1e293b; color:var(--accent); border:1px solid var(--border); }
    .muted { color:var(--muted); font-size:13px; }
    .hidden { display:none !important; }
    .sub-input { flex:1; min-width:260px; font-family:monospace; }
    .toast { position:fixed; bottom:20px; right:20px; background:#0284c7; color:#fff; padding:10px 16px; border-radius:8px; font-size:14px; z-index:99; }
  </style>
</head>
<body>
<div class="wrap">
  <div id="loginBox" class="card hidden" style="max-width:400px;margin:80px auto;">
    <h2 style="margin-top:0">登录 Clash 订阅管理</h2>
    <div class="row">
      <input id="pwd" type="password" placeholder="输入管理密码" style="flex:1" onkeydown="if(event.key==='Enter')doLogin()" />
      <button onclick="doLogin()">登录</button>
    </div>
  </div>

  <div id="appBox" class="hidden">
    <h1>
      <span>Clash 订阅与规则中心</span>
      <button class="sec" onclick="doLogout()">退出</button>
    </h1>

    <div class="card">
      <div class="muted" style="margin-bottom:8px">Clash 订阅链接（复制到 Clash Verge Rev / FlClash / Shadowrocket 即可拉取）：</div>
      <div class="row">
        <input id="subUrl" class="sub-input" readonly />
        <button onclick="copySub()">复制链接</button>
        <button class="sec" onclick="previewYaml()">预览 YAML</button>
        <button class="sec" onclick="rotateToken()">重置 Token</button>
      </div>
    </div>

    <div class="tabs">
      <button class="tab active" onclick="switchTab('nodes', this)">节点管理 (<span id="nodeCount">0</span>)</button>
      <button class="tab" onclick="switchTab('rules', this)">分流规则 (<span id="ruleCount">0</span>)</button>
      <button class="tab" onclick="switchTab('settings', this)">基础设置</button>
    </div>

    <div id="tab-nodes" class="card">
      <div class="row" style="justify-content:space-between;margin-bottom:12px;">
        <strong>已配置节点</strong>
        <button onclick="toggleAddModal(true)">+ 添加新节点（US / SG / JP）</button>
      </div>
      <div id="nodesList"></div>

      <div id="addNodeBox" class="card hidden" style="margin-top:16px;background:#0b1220;">
        <h3 id="nodeFormTitle" style="margin-top:0">添加 Clash 节点</h3>
        <div class="row" style="margin-bottom:10px;">
          <input id="newNodeName" placeholder="节点名称，例如 🇺🇸 US-LosAngeles VLESS" style="flex:1" />
          <select id="presetSelect" onchange="applyPreset()">
            <option value="">选择模板...</option>
            <option value="vless">VLESS + Reality 模板</option>
            <option value="hy2">Hysteria 2 模板</option>
            <option value="ss">Shadowsocks 模板</option>
          </select>
        </div>
        <textarea id="newNodeYaml" rows="12" placeholder="粘贴单个 Clash 节点的 YAML 配置"></textarea>
        <div class="row" style="margin-top:10px;">
          <button onclick="saveNewNode()">保存节点</button>
          <button class="sec" onclick="toggleAddModal(false)">取消</button>
        </div>
      </div>
    </div>

    <div id="tab-rules" class="card hidden">
      <div class="row" style="margin-bottom:12px;">
        <input id="quickRule" placeholder="快速置顶规则，如：DOMAIN-SUFFIX,openai.com,🚀 节点选择" style="flex:1" />
        <button onclick="prependRule()">置顶添加</button>
      </div>
      <div class="row" style="margin-bottom:8px;justify-content:space-between;">
        <span class="muted">每行一条 Clash 规则（无需写 <code>- </code> 前缀）</span>
        <button class="ok" onclick="saveRules()">保存全部规则</button>
      </div>
      <textarea id="rulesText" rows="24"></textarea>
    </div>

    <div id="tab-settings" class="card hidden">
      <div class="row" style="margin-bottom:10px;">
        <label>HTTP 端口 <input id="setPort" type="number" style="width:100px" /></label>
        <label>SOCKS 端口 <input id="setSocks" type="number" style="width:100px" /></label>
        <label>模式 <select id="setMode"><option value="rule">rule</option><option value="global">global</option><option value="direct">direct</option></select></label>
        <label><input id="setLan" type="checkbox" /> allow-lan</label>
      </div>
      <button onclick="saveSettings()">保存设置</button>
    </div>
  </div>
</div>
<div id="toast" class="toast hidden"></div>

<script>
const PRESETS = {
  vless: `type: vless
server: 1.2.3.4
port: 443
uuid: 00000000-0000-0000-0000-000000000000
network: tcp
tls: true
udp: true
flow: xtls-rprx-vision
servername: www.apple.com
reality-opts:
  public-key: YOUR_PUBLIC_KEY
  short-id: YOUR_SHORT_ID
client-fingerprint: chrome`,
  hy2: `type: hysteria2
server: 1.2.3.4
port: 8443
password: YOUR_PASSWORD
sni: www.bing.com
skip-cert-verify: true
alpn:
  - h3`,
  ss: `type: ss
server: 1.2.3.4
port: 8388
cipher: chacha20-ietf-poly1305
password: YOUR_PASSWORD
udp: true`
};

function toast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  setTimeout(() => el.classList.add('hidden'), 2400);
}

async function api(url, opts = {}) {
  const res = await fetch(url, { headers: {'Content-Type':'application/json'}, ...opts });
  if (res.status === 401) {
    document.getElementById('loginBox').classList.remove('hidden');
    document.getElementById('appBox').classList.add('hidden');
    throw new Error('Unauthorized');
  }
  if (!res.ok) {
    const err = await res.json().catch(() => ({detail: res.statusText}));
    toast('错误: ' + (err.detail || res.statusText));
    throw new Error(err.detail);
  }
  return res.json();
}

async function doLogin() {
  const password = document.getElementById('pwd').value;
  await api('/api/login', { method:'POST', body: JSON.stringify({password}) });
  document.getElementById('loginBox').classList.add('hidden');
  document.getElementById('appBox').classList.remove('hidden');
  loadState();
}

async function doLogout() {
  await api('/api/logout', { method:'POST' });
  location.reload();
}

async function loadState() {
  const data = await api('/api/state');
  document.getElementById('loginBox').classList.add('hidden');
  document.getElementById('appBox').classList.remove('hidden');
  document.getElementById('subUrl').value = data.sub_url;
  document.getElementById('nodeCount').textContent = data.nodes.length;
  document.getElementById('ruleCount').textContent = data.rules_count;
  document.getElementById('setPort').value = data.settings.port;
  document.getElementById('setSocks').value = data.settings.socks_port;
  document.getElementById('setMode').value = data.settings.mode;
  document.getElementById('setLan').checked = data.settings.allow_lan;
  renderNodes(data.nodes);
}

let CURRENT_NODES = [];
let EDITING_NODE_ID = null;

function renderNodes(nodes) {
  CURRENT_NODES = nodes;
  const box = document.getElementById('nodesList');
  box.innerHTML = '';
  nodes.forEach(n => {
    const div = document.createElement('div');
    div.className = 'node-item';
    div.innerHTML = `
      <div>
        <div><strong>${n.name}</strong> <span class="badge">${n.config.type}</span></div>
        <div class="muted">${n.config.server}:${n.config.port}</div>
      </div>
      <div class="row">
        <button class="sec" onclick="editNode('${n.id}')">编辑</button>
        <button class="sec" onclick="reuseNode('${n.id}')">复用</button>
        <button class="${n.enabled ? 'ok' : 'sec'}" onclick="toggleNode('${n.id}', ${!n.enabled})">${n.enabled ? '已启用' : '已停用'}</button>
        <button class="danger" onclick="deleteNode('${n.id}')">删除</button>
      </div>
    `;
    box.appendChild(div);
  });
}

function toggleAddModal(show, keepValues = false) {
  const box = document.getElementById('addNodeBox');
  if (show && !keepValues) {
    EDITING_NODE_ID = null;
    document.getElementById('nodeFormTitle').textContent = '添加 Clash 节点';
    document.getElementById('newNodeName').value = '';
    document.getElementById('newNodeYaml').value = '';
    document.getElementById('presetSelect').value = '';
  }
  if (!show) {
    EDITING_NODE_ID = null;
  }
  box.classList.toggle('hidden', !show);
  if (show) {
    box.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }
}

function editNode(id) {
  const node = CURRENT_NODES.find(n => n.id === id);
  if (!node) return;
  EDITING_NODE_ID = id;
  document.getElementById('nodeFormTitle').textContent = '编辑 Clash 节点';
  document.getElementById('newNodeName').value = node.name;
  document.getElementById('newNodeYaml').value = node.raw_yaml || '';
  document.getElementById('presetSelect').value = '';
  toggleAddModal(true, true);
}

function reuseNode(id) {
  const node = CURRENT_NODES.find(n => n.id === id);
  if (!node) return;
  EDITING_NODE_ID = null;
  document.getElementById('nodeFormTitle').textContent = '复用节点并新增';
  document.getElementById('newNodeName').value = node.name + ' - 副本';
  document.getElementById('newNodeYaml').value = node.raw_yaml || '';
  document.getElementById('presetSelect').value = '';
  toggleAddModal(true, true);
}

function applyPreset() {
  const k = document.getElementById('presetSelect').value;
  if (PRESETS[k]) document.getElementById('newNodeYaml').value = PRESETS[k];
}

async function saveNewNode() {
  const name = document.getElementById('newNodeName').value;
  const raw_yaml = document.getElementById('newNodeYaml').value;
  if (EDITING_NODE_ID) {
    await api(`/api/nodes/${EDITING_NODE_ID}`, { method:'PUT', body: JSON.stringify({name, raw_yaml}) });
    toast('节点已更新');
  } else {
    await api('/api/nodes', { method:'POST', body: JSON.stringify({name, enabled:true, raw_yaml}) });
    toast('节点已添加');
  }
  toggleAddModal(false);
  loadState();
}

async function toggleNode(id, enabled) {
  await api(`/api/nodes/${id}`, { method:'PUT', body: JSON.stringify({enabled}) });
  loadState();
}

async function deleteNode(id) {
  if (!confirm('确认删除该节点？')) return;
  await api(`/api/nodes/${id}`, { method:'DELETE' });
  toast('节点已删除');
  loadState();
}

async function switchTab(name, btn) {
  ['nodes','rules','settings'].forEach(t => document.getElementById('tab-'+t).classList.add('hidden'));
  document.getElementById('tab-'+name).classList.remove('hidden');
  document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  if (name === 'rules' && !document.getElementById('rulesText').value) {
    const res = await api('/api/rules');
    document.getElementById('rulesText').value = res.content;
  }
}

async function saveRules() {
  const content = document.getElementById('rulesText').value;
  const res = await api('/api/rules', { method:'PUT', body: JSON.stringify({content}) });
  document.getElementById('ruleCount').textContent = res.count;
  toast(`已保存 ${res.count} 条规则`);
}

async function prependRule() {
  const rule = document.getElementById('quickRule').value;
  const res = await api('/api/rules/prepend', { method:'POST', body: JSON.stringify({rule}) });
  document.getElementById('quickRule').value = '';
  document.getElementById('ruleCount').textContent = res.count;
  const r = await api('/api/rules');
  document.getElementById('rulesText').value = r.content;
  toast('规则已置顶添加');
}

async function saveSettings() {
  await api('/api/settings', {
    method:'PUT',
    body: JSON.stringify({
      port: Number(document.getElementById('setPort').value),
      socks_port: Number(document.getElementById('setSocks').value),
      mode: document.getElementById('setMode').value,
      allow_lan: document.getElementById('setLan').checked
    })
  });
  toast('设置已保存');
}

async function rotateToken() {
  if (!confirm('重置 Token 后旧订阅链接将失效，确认继续？')) return;
  const res = await api('/api/token/rotate', { method:'POST' });
  document.getElementById('subUrl').value = res.sub_url;
  toast('订阅 Token 已更新');
}

function copySub() {
  const el = document.getElementById('subUrl');
  navigator.clipboard.writeText(el.value);
  toast('已复制订阅链接');
}

function previewYaml() {
  window.open('/api/preview', '_blank');
}

loadState().catch(() => {});
</script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index() -> str:
    return HTML_PAGE
