#!/usr/bin/env python3
"""
dashboard.py - local web UI for lanwatch. Stdlib only.
Bound to 127.0.0.1 by default, gated by a random token printed at startup.
"""

import csv
import hmac
import io
import ipaddress
import json
import secrets
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

ONLINE_WINDOW = 90
COLS = ("mac, ip, hostname, vendor, label, trusted, iface, ifaces, ssid, "
        "first_seen, last_seen, seen_count, notes")


def stamp(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else ""


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>lanwatch</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--line:#26303d;--fg:#d7dee7;--dim:#7d8896;
--ok:#3fb950;--warn:#d29922;--bad:#f85149;--acc:#58a6ff;--new:#bc8cff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}
header{display:flex;gap:14px;align-items:center;flex-wrap:wrap;padding:12px 18px;
border-bottom:1px solid var(--line);background:var(--panel);position:sticky;top:0;z-index:5}
h1{font-size:14px;margin:0;letter-spacing:.14em;text-transform:uppercase;color:var(--acc)}
.stat{display:flex;gap:6px;align-items:baseline;color:var(--dim);font-size:11px;text-transform:uppercase;letter-spacing:.08em}
.stat b{font-size:16px;color:var(--fg)}
.stat.alert b{color:var(--bad)}
.grow{flex:1}
button,select{background:#21262d;color:var(--fg);border:1px solid var(--line);border-radius:5px;
padding:5px 11px;font:inherit;cursor:pointer}
button:hover,select:hover{border-color:var(--acc);color:var(--acc)}
button.on{background:var(--acc);color:#04101f;border-color:var(--acc);font-weight:700}
button.danger:hover{border-color:var(--bad);color:var(--bad)}
input[type=text]{background:#0b0f14;border:1px solid var(--line);border-radius:5px;
padding:5px 9px;color:var(--fg);font:inherit;width:100%}
main{padding:16px 18px 80px}
.tabs{display:flex;gap:6px;margin-bottom:12px;flex-wrap:wrap}
table{width:100%;border-collapse:collapse}
th{text-align:left;font-size:10px;letter-spacing:.1em;text-transform:uppercase;
color:var(--dim);padding:7px 9px;border-bottom:1px solid var(--line);cursor:pointer;user-select:none}
th:hover{color:var(--acc)}
td{padding:6px 9px;border-bottom:1px solid #1b222c;vertical-align:top}
tr.row{cursor:pointer}
tr.row:hover td{background:#131a23}
.dot{display:inline-block;width:7px;height:7px;border-radius:50%;background:var(--dim)}
.dot.on{background:var(--ok);box-shadow:0 0 7px var(--ok)}
.dot.unk{background:var(--warn);box-shadow:0 0 7px var(--warn)}
.mono{color:var(--dim)}
.tag{font-size:10px;padding:1px 6px;border-radius:3px;border:1px solid var(--line);color:var(--dim)}
.tag.trusted{color:var(--ok);border-color:#1f4429}
.tag.unknown{color:var(--warn);border-color:#4a3a12}
.ap{color:var(--new)}
.feed{margin-top:22px;border-top:1px solid var(--line);padding-top:12px}
.feed h2{font-size:10px;letter-spacing:.12em;text-transform:uppercase;color:var(--dim);margin:0 0 8px}
.ev{font-size:11px;color:var(--dim);padding:2px 0}
.ev b{display:inline-block;width:52px}
.ev .NEW{color:var(--new)} .ev .BACK{color:var(--acc)} .ev .TRUST{color:var(--ok)}
.ev .FORGET{color:var(--bad)}
aside{position:fixed;right:0;top:0;bottom:0;width:340px;background:var(--panel);
border-left:1px solid var(--line);padding:18px;overflow-y:auto;transform:translateX(100%);
transition:transform .18s;z-index:9}
aside.open{transform:none}
aside h2{margin:0 0 3px;font-size:15px;word-break:break-all}
aside .mac{color:var(--dim);font-size:11px;margin-bottom:14px}
dl{display:grid;grid-template-columns:78px 1fr;gap:4px 8px;margin:0 0 16px;font-size:11px}
dt{color:var(--dim)} dd{margin:0;word-break:break-word}
aside label{display:block;font-size:10px;letter-spacing:.1em;text-transform:uppercase;
color:var(--dim);margin:14px 0 5px}
aside .btns{display:flex;gap:7px;margin-top:16px}
#toast{position:fixed;bottom:18px;left:18px;display:flex;flex-direction:column;gap:7px;z-index:20}
.toast{background:#1c2431;border:1px solid var(--warn);border-left:3px solid var(--warn);
padding:8px 13px;border-radius:5px;font-size:12px}
</style></head><body>
<header>
  <h1>lanwatch</h1>
  <div class="stat"><b id="s-on">0</b>online</div>
  <div class="stat alert"><b id="s-unk">0</b>unknown</div>
  <div class="stat"><b id="s-tr">0</b>trusted</div>
  <div class="stat"><b id="s-all">0</b>known</div>
  <div class="grow"></div>
  <select id="ifsel"><option value="">all ifaces</option></select>
  <input type="text" id="q" placeholder="filter name / ip / mac / vendor" style="width:210px">
  <button id="live" class="on">live</button>
  <button id="beep">beep</button>
  <button id="grp">group</button>
  <button id="exp">export</button>
</header>
<main>
  <div class="tabs">
    <button data-tab="online" class="on">online</button>
    <button data-tab="unknown">unknown</button>
    <button data-tab="trusted">trusted</button>
    <button data-tab="ap">access points</button>
    <button data-tab="activity">activity</button>
    <button data-tab="all">all</button>
  </div>
  <table>
    <thead><tr>
      <th style="width:18px"></th><th data-s="ip">ip</th><th data-s="name">name</th>
      <th data-s="mac">mac</th><th data-s="vendor">vendor</th><th data-s="ifaces">iface</th>
      <th data-s="last_seen">last seen</th><th data-s="seen_count">hits</th>
      <th style="width:74px"></th>
    </tr></thead>
    <tbody id="rows"></tbody>
  </table>
  <div class="feed"><h2>event log</h2><div id="evs"></div></div>
</main>
<aside id="panel"></aside>
<div id="toast"></div>
<script>
const TOKEN = new URLSearchParams(location.search).get('t') || '';
const $ = id => document.getElementById(id);
let LIVE = true, TAB = 'online', SORT = 'last_seen', DIR = -1, Q = '', IF = '', GROUP = false;
let DATA = {devices: [], events: [], activity: [], now: 0, ifaces: []};
let KNOWN = new Set(), BEEP = false, OPEN = null;

const SUFFIX = new Set(['co.uk','com.au','co.jp','com.br','co.in','com.mx','co.za',
  'com.tr','com.cn','co.kr','com.sg','com.hk','co.id','com.my','com.ar','com.tw']);

function api(path, opts = {}) {
  const sep = path.includes('?') ? '&' : '?';
  opts.headers = Object.assign({'X-Token': TOKEN}, opts.headers || {});
  return fetch(path + sep + 't=' + encodeURIComponent(TOKEN), opts)
    .then(r => r.ok ? r.json() : Promise.reject(r.status));
}
function base(v) {
  const p = String(v).toLowerCase().split('.');
  if (p.length < 3) return v;
  const two = p.slice(-2).join('.');
  return SUFFIX.has(two) ? p.slice(-3).join('.') : two;
}
function beep() {
  if (!BEEP) return;
  const c = new (window.AudioContext || window.webkitAudioContext)();
  const o = c.createOscillator(), g = c.createGain();
  o.connect(g); g.connect(c.destination);
  o.frequency.value = 880; o.type = 'sine';
  g.gain.setValueAtTime(.09, c.currentTime);
  g.gain.exponentialRampToValueAtTime(.001, c.currentTime + .3);
  o.start(); o.stop(c.currentTime + .3);
}
function toast(msg) {
  const el = document.createElement('div');
  el.className = 'toast'; el.textContent = msg;
  $('toast').appendChild(el);
  setTimeout(() => el.remove(), 6000);
}
function ago(ts) {
  const d = Math.max(0, (DATA.now || Date.now() / 1000) - ts);
  if (d < 60) return Math.floor(d) + 's';
  if (d < 3600) return Math.floor(d / 60) + 'm';
  if (d < 86400) return Math.floor(d / 3600) + 'h';
  return Math.floor(d / 86400) + 'd';
}
function esc(s) {
  return String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
}
function visible() {
  let rows = DATA.devices.slice();
  if (TAB === 'online') rows = rows.filter(d => d.online);
  if (TAB === 'unknown') rows = rows.filter(d => !d.trusted);
  if (TAB === 'trusted') rows = rows.filter(d => d.trusted);
  if (TAB === 'ap') rows = rows.filter(d => d.ap);
  if (IF) rows = rows.filter(d => (d.ifaces || '').split(',').includes(IF));
  if (Q) {
    const q = Q.toLowerCase();
    rows = rows.filter(d => [d.mac, d.ip, d.name, d.vendor].join(' ').toLowerCase().includes(q));
  }
  rows.sort((a, b) => {
    let x = a[SORT] ?? '', y = b[SORT] ?? '';
    if (SORT === 'ip') { x = a.ip_sort; y = b.ip_sort; }
    return (x > y ? 1 : x < y ? -1 : 0) * DIR;
  });
  return rows;
}
function render() {
  $('s-on').textContent = DATA.devices.filter(d => d.online).length;
  $('s-unk').textContent = DATA.devices.filter(d => !d.trusted).length;
  $('s-tr').textContent = DATA.devices.filter(d => d.trusted).length;
  $('s-all').textContent = DATA.devices.length;

  const sel = $('ifsel');
  if (sel.options.length - 1 !== DATA.ifaces.length) {
    sel.innerHTML = '<option value="">all ifaces</option>' +
      DATA.ifaces.map(i => '<option>' + esc(i) + '</option>').join('');
    sel.value = IF;
  }

  const body = $('rows');
  body.textContent = '';

  if (TAB === 'activity') {
    let acts = DATA.activity.slice();
    if (GROUP) {
      const agg = {};
      for (const a of acts) {
        const b = base(a.value);
        if (!agg[b]) agg[b] = {value: b, kind: a.kind, ts: a.ts, n: 0, macs: {}};
        agg[b].n++;
        agg[b].macs[a.mac] = 1;
        if (a.ts > agg[b].ts) agg[b].ts = a.ts;
      }
      acts = Object.values(agg).sort((x, y) => y.ts - x.ts);
    }
    for (const a of acts) {
      const tr = document.createElement('tr');
      tr.innerHTML = '<td class="mono">' + ago(a.ts) + ' ago</td>' +
        '<td class="mono">' + (a.macs ? Object.keys(a.macs).length + ' dev' : esc(a.ip || '—')) + '</td>' +
        '<td><span class="tag">' + a.kind + '</span></td>' +
        '<td class="name">' + esc(a.value) + (a.n ? ' ×' + a.n : '') + '</td>';
      body.appendChild(tr);
    }
  } else {
    for (const d of visible()) {
      const tr = document.createElement('tr');
      tr.className = 'row';
      const dotCls = d.online ? (d.trusted ? 'on' : 'unk') : '';
      const label = d.label || d.hostname || (d.ssid ? '[' + d.ssid + ']' : '—');
      tr.innerHTML =
        '<td><span class="dot ' + dotCls + '"></span></td>' +
        '<td class="mono">' + esc(d.ip || '—') + '</td>' +
        '<td class="name' + (d.ap ? ' ap' : '') + '">' + esc(label) + '</td>' +
        '<td class="mono">' + d.mac + '</td>' +
        '<td class="mono">' + esc((d.vendor || '—').slice(0, 22)) + '</td>' +
        '<td class="mono">' + esc(d.ifaces || '—') + '</td>' +
        '<td class="mono">' + ago(d.last_seen) + ' ago</td>' +
        '<td class="mono">' + d.seen_count + '</td>' +
        '<td><span class="tag ' + (d.trusted ? 'trusted' : 'unknown') + '">' +
          (d.trusted ? 'trusted' : 'unknown') + '</span></td>';
      tr.onclick = () => openPanel(d.mac);
      body.appendChild(tr);
    }
  }

  $('evs').textContent = '';
  for (const e of DATA.events) {
    const el = document.createElement('div');
    el.className = 'ev';
    el.innerHTML = '<b class="' + e.kind + '">' + e.kind + '</b>' +
      esc(e.mac) + ' ' + esc(e.ip || '') + ' · ' + ago(e.ts) + ' ago';
    $('evs').appendChild(el);
  }
  if (OPEN) {
    const d = DATA.devices.find(x => x.mac === OPEN);
    if (d) fillPanel(d); else closePanel();
  }
}
function openPanel(mac) { OPEN = mac; $('panel').classList.add('open'); render(); }
function closePanel() { OPEN = null; $('panel').classList.remove('open'); }
function fillPanel(d) {
  const hist = DATA.events.filter(e => e.mac === d.mac).slice(0, 12);
  const acts = DATA.activity.filter(a => a.mac === d.mac).slice(0, 15);
  $('panel').innerHTML =
    '<button class="danger" style="float:right" onclick="closePanel()">close</button>' +
    '<h2>' + esc(d.label || d.hostname || d.ssid || 'unnamed') + '</h2>' +
    '<div class="mac">' + d.mac + '</div>' +
    '<dl><dt>ip</dt><dd>' + esc(d.ip || '—') + '</dd>' +
    '<dt>vendor</dt><dd>' + esc(d.vendor || '—') + '</dd>' +
    '<dt>hostname</dt><dd>' + esc(d.hostname || '—') + '</dd>' +
    '<dt>ssid</dt><dd>' + esc(d.ssid || '—') + '</dd>' +
    '<dt>ifaces</dt><dd>' + esc(d.ifaces || '—') + '</dd>' +
    '<dt>first seen</dt><dd>' + esc(d.first_seen_s) + '</dd>' +
    '<dt>last seen</dt><dd>' + esc(d.last_seen_s) + '</dd>' +
    '<dt>hits</dt><dd>' + d.seen_count + '</dd>' +
    '<dt>notes</dt><dd>' + esc(d.notes || '—') + '</dd></dl>' +
    '<label for="lb">label</label>' +
    '<input type="text" id="lb" value="' + esc(d.label || '') + '" placeholder="e.g. kitchen tv">' +
    '<div class="btns">' +
      '<button onclick="saveLabel(\'' + d.mac + '\')">save label</button>' +
      '<button class="' + (d.trusted ? 'on' : '') + '" onclick="setTrust(\'' + d.mac + '\',' +
        (d.trusted ? 0 : 1) + ')">' + (d.trusted ? 'trusted' : 'mark trusted') + '</button>' +
      '<button class="danger" onclick="forget(\'' + d.mac + '\')">forget</button>' +
    '</div><label>recent activity</label>' +
    (acts.length ? acts.map(a => '<div class="ev"><b>' + a.kind + '</b>' +
      esc(a.value) + ' · ' + ago(a.ts) + ' ago</div>').join('')
      : '<div class="ev">none</div>') +
    '<label>history</label>' +
    (hist.length ? hist.map(e => '<div class="ev"><b class="' + e.kind + '">' + e.kind +
      '</b>' + esc(e.ip || '') + ' · ' + esc(e.ts_s) + '</div>').join('')
      : '<div class="ev">no events</div>');
}
function saveLabel(mac) {
  api('/api/device/' + mac, {method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({label: $('lb').value})}).then(poll);
}
function setTrust(mac, v) {
  api('/api/device/' + mac, {method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({trusted: v})}).then(poll);
}
function forget(mac) {
  api('/api/device/' + mac, {method: 'DELETE'}).then(() => { closePanel(); poll(); });
}
function poll() {
  if (!LIVE) return;
  api('/api/state').then(s => {
    for (const d of s.devices) {
      if (!KNOWN.has(d.mac)) {
        KNOWN.add(d.mac);
        if (!d.trusted && d.online) { toast('new device: ' + (d.ip || d.mac)); beep(); }
      }
    }
    DATA = s; render();
  }).catch(e => { if (e === 401) toast('bad token'); });
}
$('q').oninput = e => { Q = e.target.value; render(); };
$('ifsel').onchange = e => { IF = e.target.value; render(); };
$('live').onclick = e => {
  LIVE = !LIVE;
  e.target.classList.toggle('on', LIVE);
  e.target.textContent = LIVE ? 'live' : 'paused';
  if (LIVE) poll();
};
$('beep').onclick = e => { BEEP = !BEEP; e.target.classList.toggle('on', BEEP); };
$('grp').onclick = e => { GROUP = !GROUP; e.target.classList.toggle('on', GROUP); render(); };
$('exp').onclick = () => location.href = '/api/export?fmt=csv&t=' + encodeURIComponent(TOKEN);
document.querySelectorAll('[data-tab]').forEach(b => b.onclick = () => {
  TAB = b.dataset.tab;
  document.querySelectorAll('[data-tab]').forEach(x => x.classList.toggle('on', x === b));
  render();
});
document.querySelectorAll('[data-s]').forEach(h => h.onclick = () => {
  const k = h.dataset.s;
  DIR = (SORT === k) ? -DIR : 1;
  SORT = k; render();
});
document.onkeydown = e => { if (e.key === 'Escape') closePanel(); };
setInterval(poll, 2000);
poll();
</script></body></html>"""


def make_handler(db, lock, ctx):
    class Handler(BaseHTTPRequestHandler):
        server_version = "lanwatch"

        def log_message(self, *a):
            pass

        def _auth(self):
            q = parse_qs(urlparse(self.path).query)
            tok = q.get("t", [""])[0] or self.headers.get("X-Token", "")
            return hmac.compare_digest(tok, ctx["token"])

        def _send(self, code, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _json(self, obj, code=200):
            self._send(code, json.dumps(obj))

        def do_GET(self):
            url = urlparse(self.path)
            if url.path in ("/", "/index.html"):
                return self._send(200, PAGE.replace("__TOKEN__", ctx["token"]),
                                  "text/html; charset=utf-8")
            if not self._auth():
                return self._json({"error": "unauthorized"}, 401)
            if url.path == "/api/state":
                return self._json(state(db, lock, ctx))
            if url.path == "/api/export":
                return self._export(db, lock, parse_qs(url.query).get("fmt", ["csv"])[0])
            self._json({"error": "not found"}, 404)

        def do_POST(self):
            if not self._auth():
                return self._json({"error": "unauthorized"}, 401)
            mac = self.path.split("/api/device/")[-1].split("?")[0].lower()
            try:
                n = int(self.headers.get("Content-Length", 0))
                body = json.loads(self.rfile.read(n) or b"{}")
            except Exception:
                body = {}
            with lock:
                if "label" in body:
                    db.execute("UPDATE devices SET label=? WHERE mac=?",
                               (str(body["label"])[:64], mac))
                if "trusted" in body:
                    db.execute("UPDATE devices SET trusted=? WHERE mac=?",
                               (1 if body["trusted"] else 0, mac))
                    db.execute("INSERT INTO events(ts, mac, ip, kind) "
                               "SELECT ?, mac, ip, 'TRUST' FROM devices WHERE mac=?",
                               (time.time(), mac))
                db.commit()
            self._json({"ok": True})

        def do_DELETE(self):
            if not self._auth():
                return self._json({"error": "unauthorized"}, 401)
            mac = self.path.split("/api/device/")[-1].split("?")[0].lower()
            with lock:
                db.execute("INSERT INTO events(ts, mac, ip, kind) "
                           "SELECT ?, mac, ip, 'FORGET' FROM devices WHERE mac=?",
                           (time.time(), mac))
                db.execute("DELETE FROM devices WHERE mac=?", (mac,))
                db.commit()
            self._json({"ok": True})

        def _export(self, db, lock, fmt):
            with lock:
                rows = db.execute(f"SELECT {COLS} FROM devices ORDER BY first_seen").fetchall()
            head = [c.strip() for c in COLS.split(",")]
            if fmt == "json":
                return self._json([dict(zip(head, r)) for r in rows])
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(head)
            w.writerows(rows)
            self._send(200, buf.getvalue(), "text/csv; charset=utf-8")

    return Handler


def state(db, lock, ctx):
    now = time.time()
    with lock:
        rows = db.execute(f"SELECT {COLS} FROM devices").fetchall()
        ev = db.execute("SELECT ts, mac, ip, kind FROM events "
                        "ORDER BY ts DESC LIMIT 60").fetchall()
        act = db.execute("SELECT ts, mac, ip, kind, value FROM activity "
                         "ORDER BY ts DESC LIMIT 100").fetchall()

    devices = []
    for (mac, ip, host, vendor, label, trusted, iface, ifaces, ssid,
         first, last, count, notes) in rows:
        try:
            sort_key = int(ipaddress.ip_address(ip))
        except Exception:
            sort_key = 0
        devices.append({
            "mac": mac, "ip": ip or "", "hostname": host or "", "vendor": vendor or "",
            "label": label or "", "trusted": bool(trusted),
            "iface": iface or "", "ifaces": ifaces or "",
            "ssid": ssid or "", "ap": bool(ssid),
            "first_seen": first, "last_seen": last, "seen_count": count,
            "notes": notes or "", "online": (now - last) < ONLINE_WINDOW,
            "first_seen_s": stamp(first), "last_seen_s": stamp(last),
            "ip_sort": sort_key,
        })

    events = [{"ts": t, "ts_s": stamp(t), "mac": m, "ip": i, "kind": k}
              for t, m, i, k in ev]
    activity = [{"ts": t, "ts_s": stamp(t), "mac": m, "ip": i, "kind": k,
                 "value": v} for t, m, i, k, v in act]
    return {"now": now, "ifaces": sorted(ctx["ifaces"]), "devices": devices,
            "events": events, "activity": activity}


def start(db, lock, ifaces, bind="127.0.0.1", port=8787, token=None):
    token = token or secrets.token_urlsafe(18)
    ctx = {"token": token, "ifaces": ifaces}
    srv = ThreadingHTTPServer((bind, port), make_handler(db, lock, ctx))
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    host = "127.0.0.1" if bind in ("0.0.0.0", "::") else bind
    return f"http://{host}:{srv.server_address[1]}/?t={token}"
