#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""端到端测试：mock WebDAV 服务器 + 签到面板备份/还原全链路。"""
import json, os, sys, threading, time, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checkin_panel as cp

# ---------- mock WebDAV ----------
STORE = {}  # path -> bytes
MTIMES = {}  # path -> epoch（递增保证排序确定）
_MTIME_TICK = [time.time() - 1000]

class WD(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _auth_ok(self):
        return self.headers.get("Authorization") == "Basic dXNlcjpwYXNz"  # user:pass

    def _method(self):
        # 去掉 query
        return self.path.split("?")[0]

    def handle_one(self, method, body=None):
        p = self._method()
        if not self._auth_ok():
            self.send_response(401); self.end_headers(); return
        p = p.rstrip("/")
        if method == "MKCOL":
            STORE[p] = b""
            self.send_response(201); self.end_headers(); return
        if method == "PROPFIND":
            dirp = p.rstrip("/")
            items = [k for k in STORE if k.startswith(dirp + "/") and STORE[k]]
            xml = ['<?xml version="1.0" encoding="utf-8"?>', '<d:multistatus xmlns:d="DAV:">']
            xml.append('<d:response><d:href>%s/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>' % dirp)
            import email.utils
            for k in items:
                name = k.rsplit("/", 1)[-1]
                xml.append('<d:response><d:href>%s</d:href><d:propstat><d:prop>'
                           '<d:resourcetype/><d:getcontentlength>%d</d:getcontentlength>'
                           '<d:getlastmodified>%s</d:getlastmodified>'
                           '</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>'
                           % (k, len(STORE[k]), email.utils.formatdate(MTIMES.get(k, time.time()), usegmt=True)))
            xml.append('</d:multistatus>')
            data = "\r\n".join(xml).encode("utf-8")
            self.send_response(207)
            self.send_header("Content-Type", "application/xml; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if method == "PUT":
            n = int(self.headers.get("Content-Length") or 0)
            STORE[p] = self.rfile.read(n)
            _MTIME_TICK[0] += 1.0
            MTIMES[p] = _MTIME_TICK[0]
            self.send_response(201); self.end_headers(); return
        if method == "GET":
            if p in STORE and STORE[p]:
                data = STORE[p]
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_response(404); self.end_headers()
            return
        if method == "DELETE":
            STORE.pop(p, None)
            MTIMES.pop(p, None)
            self.send_response(204); self.end_headers(); return
        self.send_response(405); self.end_headers()

    def do_MKCOL(self): self.handle_one("MKCOL")
    def do_PROPFIND(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n: self.rfile.read(n)
        self.handle_one("PROPFIND")
    def do_PUT(self): self.handle_one("PUT")
    def do_GET(self): self.handle_one("GET")
    def do_DELETE(self): self.handle_one("DELETE")

wd_srv = ThreadingHTTPServer(("127.0.0.1", 0), WD)
WD_PORT_NO = wd_srv.server_address[1]
threading.Thread(target=wd_srv.serve_forever, daemon=True).start()
WD_URL = "http://127.0.0.1:%d/dav/checkin/" % WD_PORT_NO
print("mock WebDAV at", WD_URL)

# ---------- 面板准备 ----------
cp.DB_FILE = "/tmp/test_checkin_tasks.json"
cp.AUTH_FILE = "/tmp/test_checkin_auth.json"
cp.LOG_FILE = "/tmp/test_checkin.log"
if os.path.exists(cp.DB_FILE): os.remove(cp.DB_FILE)
if os.path.exists(cp.AUTH_FILE): os.remove(cp.AUTH_FILE)

db = cp.load_db()
db["tasks"] = [
    dict(cp.blank_task(), id="aaa", name="任务A"),
    dict(cp.blank_task(), id="bbb", name="任务B"),
]
db["notify"] = {"smtp_host": "smtp.qq.com", "smtp_user": "a@b.c", "smtp_pass": "secret", "mail_to": "x@y.z"}
db["webdav"] = {"enabled": True, "targets": [
    {"id": "wd1", "name": "mock", "url": WD_URL, "username": "user", "password": "pass",
     "enabled": True, "interval_hours": 12, "keep": 7, "next_at": 0},
]}
cp.save_db(db)
print("fixture db ready")

def expect(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        global FAILED
        FAILED = True
FAILED = False

# ---------- 1. wd_test ----------
ok, msg = cp.wd_test(WD_URL, "user", "pass")
expect(ok, "wd_test 连接+认证 (%s)" % (msg or "ok"))

ok, msg = cp.wd_test(WD_URL, "user", "wrongpw")
expect(not ok and "认证" in (msg or ""), "wd_test 错误密码被拒 (%s)" % msg)

# ---------- 2. put / list / get / delete ----------
cp.wd_put(WD_URL, "user", "pass", "checkin-backup-test1.json", json.dumps({"a": 1}))
files = cp.wd_list(WD_URL, "user", "pass")
expect(any(f["filename"] == "checkin-backup-test1.json" for f in files), "wd_list 能看到刚上传的文件")
raw = cp.wd_get(WD_URL, "user", "pass", "checkin-backup-test1.json")
expect(json.loads(raw)["a"] == 1, "wd_get 内容一致")

# ---------- 3. 自动备份推送 ----------
ok, msg, fname = cp.webdav_autobackup(force=True)
expect(ok, "webdav_autobackup 推送 (%s)" % msg)
expect(fname and fname.startswith("checkin-backup-"), "备份文件名前缀正确: %s" % fname)
with cp._LOCK:
    w = cp.load_db().get("webdav") or {}
expect(w.get("last_status") == "ok", "状态记录 ok")

# ---------- 4. 保留份数清理 ----------
for i in range(10):
    cp.wd_put(WD_URL, "user", "pass", "checkin-backup-old%02d.json" % i, "{}")
ok, msg, _ = cp.webdav_autobackup(force=True)
files = [f for f in cp.wd_list(WD_URL, "user", "pass") if f["filename"].startswith(cp.WD_PREFIX)]
expect(ok, "第二次备份成功 (%s)" % msg)
expect(len(files) <= 7, "保留份数生效，云端剩 %d 份" % len(files))

# 清空云端，后续 API 测试从干净状态开始
for f in list(cp.wd_list(WD_URL, "user", "pass")):
    cp.wd_delete(WD_URL, "user", "pass", f["filename"])

# ---------- 5. 还原: overwrite / merge ----------
backup = cp.build_backup()
# overwrite: 修改当前 db 后用旧快照还原
with cp._LOCK:
    db = cp.load_db()
    db["tasks"] = [dict(cp.blank_task(), id="ccc", name="任务C")]
    db["notify"] = {}
    cp.save_db(db)
n = cp.restore_backup(backup, "overwrite")
with cp._LOCK:
    db = cp.load_db()
expect(n == 2 and [t["id"] for t in db["tasks"]] == ["aaa", "bbb"], "覆盖还原=快照（2 个任务）")
expect(db["notify"].get("smtp_pass") == "secret", "覆盖还原还原邮件配置")

with cp._LOCK:
    db = cp.load_db()
    db["tasks"].append(dict(cp.blank_task(), id="ddd", name="任务D"))
    cp.save_db(db)
n = cp.restore_backup(backup, "merge")
with cp._LOCK:
    db = cp.load_db()
ids = sorted(t["id"] for t in db["tasks"])
expect(ids == ["aaa", "bbb", "ddd"], "合并覆盖：备份覆盖同名、其余保留 %s" % ids)

# ---------- 6. 校验器 ----------
for bad in [{"format": "x"}, {"format": "checkin-backup"}, {"format": "checkin-backup", "formatVersion": 1}]:
    try:
        cp.validate_backup(bad)
        expect(False, "校验器拒绝 %s" % json.dumps(bad)[:40])
    except cp.WdError:
        expect(True, "校验器拒绝 %s" % json.dumps(bad)[:40])

# ---------- 7. API 层（起真实 HTTP 服务） ----------
import urllib.request as ur

api = ThreadingHTTPServer(("127.0.0.1", 0), cp.H)
API_PORT = api.server_address[1]
threading.Thread(target=api.serve_forever, daemon=True).start()
BASE = "http://127.0.0.1:%d" % API_PORT

# 登录拿 cookie
cp.setup_admin("admin", "admin123")
req = ur.Request(BASE + "/api/auth/login", data=json.dumps({"user": "admin", "pass": "admin123"}).encode(),
                 headers={"content-type": "application/json"}, method="POST")
resp = ur.urlopen(req, timeout=5)
cookie = resp.headers.get("Set-Cookie", "").split(";")[0]
print("cookie:", cookie[:20], "...")

def api_post(path, body):
    req = ur.Request(BASE + path, data=json.dumps(body).encode(),
                     headers={"content-type": "application/json", "Cookie": cookie}, method="POST")
    try:
        return json.loads(ur.urlopen(req, timeout=10).read().decode())
    except urllib.error.HTTPError as e:
        return {"ok": False, "status": e.code}

def api_get(path):
    req = ur.Request(BASE + path, headers={"Cookie": cookie})
    return json.loads(ur.urlopen(req, timeout=10).read().decode())

# 保存 webdav 配置
r = api_post("/api/webdav/save", {"enabled": True, "targets": [{
    "name": "mock", "url": WD_URL, "username": "user", "password": "pass",
    "enabled": True, "interval_hours": 12, "keep": 5}]})
expect(r.get("ok"), "api/webdav/save (%s)" % r.get("msg", ""))

# state 里 webdav 脱敏
st = api_get("/api/state")
wt = (st["data"].get("webdav") or {}).get("targets") or []
expect(wt and "password" not in wt[0] and wt[0].get("has_pw") is True, "state 返回 has_pw 不含明文密码")
expect((st["data"].get("webdav") or {}).get("enabled") is True, "state 返回 enabled")

# test
r = api_post("/api/webdav/test", {"id": wt[0]["id"]})
expect(r.get("ok"), "api/webdav/test (%s)" % r.get("msg", ""))

# backup
r = api_post("/api/webdav/backup", {"id": wt[0]["id"]})
expect(r.get("ok"), "api/webdav/backup (%s)" % r.get("msg", ""))

# list
r = api_post("/api/webdav/list", {"id": wt[0]["id"]})
expect(r.get("ok") and len(r.get("files") or []) >= 1, "api/webdav/list %d 个文件" % len(r.get("files") or []))
fn = r["files"][0]["filename"]

# restore
with cp._LOCK:
    db = cp.load_db()
    db["tasks"] = []
    cp.save_db(db)
r = api_post("/api/webdav/restore", {"id": wt[0]["id"], "filename": fn, "mode": "overwrite"})
expect(r.get("ok"), "api/webdav/restore overwrite (%s)" % r.get("msg", ""))
with cp._LOCK:
    expect(len(cp.load_db()["tasks"]) == 3, "还原后任务数=3（快照时已有 3 个任务，覆盖还原=快照）")

# 恶意文件名
r = api_post("/api/webdav/restore", {"id": wt[0]["id"], "filename": "../../etc/passwd", "mode": "merge"})
expect(not r.get("ok"), "路径穿越文件名被拒")

# download
req = ur.Request(BASE + "/api/webdav/download?target_id=%s&filename=%s" % (wt[0]["id"], fn), headers={"Cookie": cookie})
dl = ur.urlopen(req, timeout=10).read()
expect(json.loads(dl)["format"] == "checkin-backup", "download 端点返回备份 JSON")

print()
print("=" * 40)
print("ALL PASSED" if not FAILED else "SOME TESTS FAILED")
sys.exit(1 if FAILED else 0)
