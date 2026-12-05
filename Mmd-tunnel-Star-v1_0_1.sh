#!/usr/bin/env bash
# MMD Tunnel: آپلود از ایران، دانلود مستقیم از خارج (VLESS + XHTTP + REALITY)
# اجرا: sudo bash Mmd-tunnel-Star-v1.0.1.sh   (آدرس پنل بعد از نصب: sudo mmd-tunnel info)
set -euo pipefail
die() { echo "خطا: $*" >&2; exit 1; }
need_root() { [[ $(id -u) == 0 ]] || die "با sudo اجرا کن."; }
port_ok() { [[ $1 =~ ^[0-9]{1,5}$ ]] && ((10#$1 >= 1 && 10#$1 <= 65535)) || die "پورت نامعتبر: $1"; }
unit=/etc/systemd/system/mmd-tunnel

iran() {
  need_root
  local exit_ip=${1:-} port=${2:-443} listen proxy
  listen=${3:-$port}
  [[ $exit_ip =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || die "آدرس سرور خارج را بده."
  port_ok "$port"; port_ok "$listen"
  for proxy in /usr/lib/systemd/systemd-socket-proxyd /lib/systemd/systemd-socket-proxyd; do [[ -x $proxy ]] && break; done
  [[ -x $proxy ]] || die "systemd-socket-proxyd پیدا نشد."
  systemctl stop mmd-tunnel.socket mmd-tunnel.service 2>/dev/null || true
  cat > $unit.socket <<UNIT
[Socket]
ListenStream=$listen
[Install]
WantedBy=sockets.target
UNIT
  cat > $unit.service <<UNIT
[Unit]
Requires=mmd-tunnel.socket
After=network-online.target mmd-tunnel.socket
[Service]
ExecStart=$proxy --connections-max=4096 $exit_ip:$port
DynamicUser=yes
LimitNOFILE=65535
UNIT
  systemctl daemon-reload
  systemctl enable --now mmd-tunnel.socket
  echo "آماده شد: پورت $listen ایران به $exit_ip:$port فرستاده می‌شود."
}

link() {
  local v
  for v in IRAN_IP IRAN_PORT EXIT_IP EXIT_PORT UUID SNI PUBLIC_KEY SHORT_ID XPATH; do
    [[ -n ${!v:-} ]] || read -r -p "$v: " "$v"
    export "${v?}"
  done
  python3 - <<'PY'
import json, os, urllib.parse as u
e = os.environ
reality = {"serverName": e["SNI"], "publicKey": e["PUBLIC_KEY"], "shortId": e["SHORT_ID"], "fingerprint": "chrome"}
down = {"address": e["EXIT_IP"], "port": int(e["EXIT_PORT"]), "network": "xhttp", "security": "reality",
        "realitySettings": reality, "xhttpSettings": {"path": e["XPATH"]}}
q = {"encryption": "none", "type": "xhttp", "path": e["XPATH"], "mode": "stream-up", "security": "reality",
     "sni": e["SNI"], "pbk": e["PUBLIC_KEY"], "sid": e["SHORT_ID"], "fp": "chrome",
     "extra": json.dumps({"downloadSettings": down}, separators=(",", ":"))}
print("\nلینک:\nvless://%s@%s:%s?%s#MMD-Tunnel" % (e["UUID"], e["IRAN_IP"], e["IRAN_PORT"], u.urlencode(q, quote_via=u.quote)))
cfg = {"log": {"loglevel": "warning"},
  "inbounds": [{"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"udp": True}}],
  "outbounds": [{"protocol": "vless",
    "settings": {"vnext": [{"address": e["IRAN_IP"], "port": int(e["IRAN_PORT"]),
                            "users": [{"id": e["UUID"], "encryption": "none"}]}]},
    "streamSettings": {"network": "xhttp", "security": "reality", "realitySettings": reality,
      "xhttpSettings": {"path": e["XPATH"], "mode": "stream-up", "extra": {"downloadSettings": down}}}}]}
with open("client.json", "w") as f:
    json.dump(cfg, f, indent=2)
print("\nکانفیگ کامل در client.json ذخیره شد.")
if e.get("SHOW_JSON"):
    print(json.dumps(cfg, indent=2))
PY
}


write_app() {
cat > "$1/app.py" <<'MMDPY'
import hmac, threading, json, os, re, secrets, shutil, socket, ssl, statistics, subprocess, sys, tempfile, time
import base64, hashlib, http.client, urllib.parse
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SH = os.environ["MMD_SH"]
HERE = os.path.dirname(os.path.abspath(__file__))
ETC = os.environ.get("MMD_CERT_DIR", "/etc/mmd-tunnel")
SESSIONS, FAILS, LOCK = {}, {}, threading.Lock()
KEYS = ["IRAN_IP", "IRAN_PORT", "EXIT_IP", "EXIT_PORT", "UUID", "SNI", "PUBLIC_KEY", "SHORT_ID", "XPATH"]
SPEED = os.environ.get("SPEED_URL", "https://speed.cloudflare.com")

def host(v):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", v or ""):
        raise ValueError("آدرس سرور نامعتبر است")
    return v

def port(v):
    if not re.fullmatch(r"\d{1,5}", str(v)) or not 0 < int(v) < 65536:
        raise ValueError("پورت نامعتبر است")
    return int(v)

def check(ip, p, sni=""):
    ip, p = host(ip), port(p)
    res = {}
    if shutil.which("ping"):
        out = subprocess.run(["ping", "-c", "5", "-i", "0.3", "-W", "2", ip], capture_output=True, text=True, timeout=30).stdout
        loss = re.search(r"([\d.]+)% packet loss", out)
        avg = re.search(r"= [\d.]+/([\d.]+)/", out)
        res["ping"] = {"ok": bool(avg), "text": "%s ms · loss %s%%" % (avg[1], loss[1]) if avg else "بدون پاسخ (شاید ICMP بسته است)"}
    else:
        res["ping"] = {"ok": False, "text": "دستور ping نصب نیست"}
    times, error = [], ""
    for _ in range(5):
        start = time.monotonic()
        try:
            socket.create_connection((ip, p), timeout=4).close()
            times.append((time.monotonic() - start) * 1000)
        except OSError as e:
            error = str(e)
    res["tcp"] = {"ok": len(times) == 5, "text": "%.0f ms · %d/5 موفق" % (statistics.median(times), len(times)) if times else "وصل نشد: " + error}
    if sni:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # فقط آزمایش دست‌دهی
        try:
            with socket.create_connection((ip, p), timeout=6) as s, ctx.wrap_socket(s, server_hostname=host(sni)) as t:
                res["tls"] = {"ok": True, "text": t.version()}
        except OSError as e:
            res["tls"] = {"ok": False, "text": str(e)}
    return res

def find_xray():
    for x in (os.environ.get("XRAY_BIN"), "/usr/local/lib/mmd-tunnel/xray", "/usr/local/x-ui/bin/xray-linux-amd64",
              "/usr/local/x-ui/bin/xray-linux-arm64", shutil.which("xray")):
        if x and os.access(x, os.X_OK):
            return x
    raise ValueError("Xray پیدا نشد. از منو گزینه ۶ را اجرا کن.")

def run_sh(args, env=None, cwd=None):
    p = subprocess.run(["bash", SH] + args, env={**os.environ, **(env or {})}, cwd=cwd,
                       capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)
    return p.returncode, p.stdout + p.stderr

def make_link(d, tmp):
    missing = [k for k in KEYS if not d.get(k)]
    if missing:
        raise ValueError("فیلدهای خالی: " + ", ".join(missing))
    code, out = run_sh(["link"], {k: str(d[k]) for k in KEYS}, tmp)
    if code:
        raise ValueError(out)
    with open(os.path.join(tmp, "client.json")) as f:
        return out, json.load(f)

def speed(d):
    """Xray موقت را بالا می‌آورد و از داخل خود تونل اندازه می‌گیرد."""
    xray = find_xray()
    with tempfile.TemporaryDirectory() as tmp:
        _, cfg = make_link(d, tmp)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            socks = s.getsockname()[1]
        cfg["inbounds"][0].update(port=socks)
        path = os.path.join(tmp, "test.json")
        with open(path, "w") as f:
            json.dump(cfg, f)
        proc = subprocess.Popen([xray, "run", "-c", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            time.sleep(1.5)
            if proc.poll() is not None:
                raise ValueError("Xray اجرا نشد؛ مقدارهای کانفیگ را بررسی کن.")
            def curl(url, *extra):
                p = subprocess.run(["curl", "-sS", "--fail", "--noproxy", "", "-x", "socks5h://127.0.0.1:%d" % socks,
                    "--connect-timeout", "10", "--max-time", "30", "-o", os.devnull,
                    "-w", "%{time_starttransfer} %{speed_download} %{speed_upload} %{size_download}", *extra, url],
                    capture_output=True, text=True, timeout=40)
                if p.returncode:
                    raise ValueError("انتقال از تونل ناموفق بود: " + p.stderr.strip())
                return [float(x) for x in p.stdout.split()]
            delays = [curl(SPEED + "/__down?bytes=1")[0] * 1000 for _ in range(3)]
            blob = os.path.join(tmp, "up.bin")
            with open(blob, "wb") as f:
                f.write(os.urandom(4_000_000))
            up = curl(SPEED + "/__up", "--data-binary", "@" + blob, "-H", "Content-Type: application/octet-stream")
        finally:
            proc.terminate()
            proc.wait(timeout=5)
    return {"delay": round(statistics.median(delays)), "up": round(up[2] * 8 / 1e6, 1)}

def load(name):
    try:
        with open(os.path.join(ETC, name)) as f:
            return json.load(f)
    except FileNotFoundError:
        return {}

def store(name, data):
    fd = os.open(os.path.join(ETC, name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)

def digest(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 600000).hex()

def set_password(password):
    salt = secrets.token_hex(16)
    store("auth.json", {"salt": salt, "hash": digest(password, salt)})

def verify(user, password):
    a = load("auth.json")
    good = hmac.compare_digest(digest(password, a["salt"]), a["hash"])
    return good and user == "admin"

def login(ip, d):
    with LOCK:  # تلاش‌ها یکی‌یکی بررسی می‌شوند
        count, since = FAILS.get(ip, (0, 0))
        if time.time() - since > 900:
            count = 0
        if count >= 5:
            raise ValueError("تلاش زیاد؛ ۱۵ دقیقه صبر کن.")
        if not verify(str(d.get("user", "")), str(d.get("password", ""))[:200]):
            FAILS[ip] = (count + 1, time.time())
            time.sleep(1)
            raise ValueError("نام کاربری یا رمز نادرست است")
        FAILS.pop(ip, None)
        sid = secrets.token_urlsafe(32)
        SESSIONS[sid] = time.time() + 3600 * 8
        return sid

def xui_get(cfg):
    """فهرست اینباندها؛ توکن فقط بعد از تأیید گواهی فرستاده می‌شود."""
    u = urllib.parse.urlsplit(cfg["url"])
    pin = cfg.get("pin")
    ctx = ssl.create_default_context()
    if pin:
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    if u.scheme == "http":
        conn, pin = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=20), ""
    else:
        conn = http.client.HTTPSConnection(u.hostname, u.port or 443, context=ctx, timeout=20)
    try:
        conn.connect()
        if pin and hashlib.sha256(conn.sock.getpeercert(True)).hexdigest() != pin:
            raise ValueError("گواهی 3x-ui عوض شده است؛ اتصال قطع شد.")
        conn.request("GET", u.path.rstrip("/") + "/panel/api/inbounds/list",
                     headers={"Authorization": "Bearer " + cfg["token"], "Accept": "application/json"})
        r = conn.getresponse()
        body = r.read(20_000_000)
        if r.status != 200:
            raise ValueError("3x-ui پاسخ %d داد؛ آدرس، مسیر پنل و توکن را بررسی کن." % r.status)
        return json.loads(body)["obj"] or []
    finally:
        conn.close()

def connect_xui(d):
    url = str(d.get("url", "")).strip().rstrip("/")
    if url.endswith("/panel"):
        url = url[:-6]
    u = urllib.parse.urlsplit(url)
    if not u.hostname or not (u.scheme == "https" or (u.scheme == "http" and u.hostname == "127.0.0.1")):
        raise ValueError("آدرس باید https:// باشد (http فقط برای 127.0.0.1)")
    token = str(d.get("token", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9._~+/=-]{8,300}", token):
        raise ValueError("توکن نامعتبر است")
    cfg = {"url": url, "token": token, "pin": str(d.get("pin", "")),
           "exit": host(str(d.get("exit", "")).strip())}
    try:
        xui_get(cfg)
    except ssl.SSLCertVerificationError:
        pem = ssl.get_server_certificate((u.hostname, u.port or 443), timeout=15)
        return {"confirm": hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()}
    store("xui.json", cfg)
    return {"ok": True}

def obj(v):
    return json.loads(v) if isinstance(v, str) and v else (v or {})

def inbounds():
    cfg = load("xui.json")
    if not cfg:
        raise ValueError("اول 3x-ui را وصل کن")
    found = []
    for i in xui_get(cfg):
        st, se = obj(i.get("streamSettings")), obj(i.get("settings"))
        if (i.get("protocol"), st.get("network"), st.get("security")) != ("vless", "xhttp", "reality"):
            continue
        if not i.get("enable") or se.get("decryption", "none") not in ("", "none"):
            continue
        r, x = st.get("realitySettings", {}), st.get("xhttpSettings", {})
        rs = r.get("settings", {})
        if x.get("mode", "auto") not in ("", "auto", "stream-up"):
            continue
        found.append({"id": i["id"], "name": i.get("remark") or "inbound", "port": i["port"],
            "sni": (r.get("serverNames") or [""])[0], "pbk": rs.get("publicKey") or rs.get("password") or "",
            "sid": (r.get("shortIds") or [""])[0], "path": x.get("path") or "/",
            "clients": [c for c in se.get("clients", []) if c.get("enable", True)]})
    return cfg, found

def values(d):
    """همه مقدارهای تونل را از 3x-ui می‌سازد."""
    cfg, found = inbounds()
    i = next((x for x in found if str(x["id"]) == str(d.get("inbound"))), None)
    if not i:
        raise ValueError("اینباند مناسب انتخاب نشده است")
    c = next((x for x in i["clients"] if x.get("email") == d.get("client")), None)
    return {"EXIT_IP": cfg["exit"], "EXIT_PORT": i["port"], "SNI": i["sni"], "PUBLIC_KEY": i["pbk"],
            "SHORT_ID": i["sid"], "XPATH": i["path"], "UUID": c["id"] if c else "",
            "IRAN_IP": host(d.get("iran")), "IRAN_PORT": port(d.get("tport"))}

def action(name, d):
    if name == "connect":
        return connect_xui(d)
    if name == "inbounds":
        # کلیدها و UUIDها به مرورگر فرستاده نمی‌شوند
        return {"list": [{"id": i["id"], "name": "%s (%s)" % (i["name"], i["port"]),
                          "clients": [c.get("email") for c in i["clients"]]} for i in inbounds()[1]],
                "tport": load("tunnel.json").get("tport", ""), "iran": load("tunnel.json").get("iran", "")}
    if name == "password":
        if not verify("admin", str(d.get("old", ""))):
            raise ValueError("رمز فعلی نادرست است")
        if len(str(d.get("new", ""))) < 10:
            raise ValueError("رمز جدید حداقل ۱۰ نویسه باشد")
        set_password(d["new"])
        SESSIONS.clear()
        return {"text": "رمز عوض شد؛ دوباره وارد شو."}
    if name == "xray":
        with tempfile.TemporaryDirectory() as tmp:
            args = ["get-xray"]
            if d.get("file"):
                args.append(os.path.join(tmp, "x.zip"))
                with open(args[1], "wb") as f:
                    f.write(base64.b64decode(d["file"]))
            return {"text": run_sh(args)[1]}
    if name in ("check", "speed", "link", "create"):
        d = {**values(d), "tport": d.get("tport")}
    if name == "check":
        return check(d["IRAN_IP"], d["IRAN_PORT"], d["SNI"])
    if name == "speed":
        return speed(d)
    if name == "link":
        with tempfile.TemporaryDirectory() as tmp:
            out, cfg = make_link(d, tmp)
        return {"link": next(l for l in out.splitlines() if l.startswith("vless://")), "json": json.dumps(cfg, indent=2)}
    if name == "create":
        store("tunnel.json", {"tport": d["IRAN_PORT"], "iran": d["IRAN_IP"]})
        return {"text": "curl -fsSL https://raw.githubusercontent.com/demmd96/Mmd-Tunnel/main/Mmd-tunnel-Star-v1.0.1.sh -o Mmd-tunnel-Star-v1.0.1.sh && sudo bash Mmd-tunnel-Star-v1.0.1.sh iran %s %d %d"
                % (d["EXIT_IP"], int(d["EXIT_PORT"]), d["IRAN_PORT"])}
    raise ValueError("دستور ناشناخته")

class Handler(BaseHTTPRequestHandler):
    timeout = 60

    def send(self, code, body, kind="application/json", cookie=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        if cookie is not None:
            age = 28800 if cookie else 0
            self.send_header("Set-Cookie", "mmd=%s; Path=/; Max-Age=%d; HttpOnly; Secure; SameSite=Strict" % (cookie, age))
        self.end_headers()
        self.wfile.write(data)

    def session(self):
        c = SimpleCookie(self.headers.get("Cookie", "")).get("mmd")
        return c.value if c and SESSIONS.get(c.value, 0) > time.time() else None

    def do_GET(self):
        with open(os.path.join(HERE, "page.html")) as f:
            self.send(200, f.read(), "text/html")

    def do_POST(self):
        try:
            # هدر سفارشی جلوی درخواست از سایت‌های دیگر را می‌گیرد
            if self.headers.get("X-MMD") != "1":
                return self.send(403, json.dumps({"error": "درخواست رد شد"}))
            name = self.path[1:]
            sid = self.session()
            if name != "login" and not sid:
                return self.send(401, json.dumps({"error": "وارد شو"}))
            size = int(self.headers.get("Content-Length", 0))
            limit = 60_000_000 if name == "xray" else 20000
            if not 0 <= size <= limit:
                raise ValueError("درخواست نامعتبر")
            d = json.loads(self.rfile.read(size))
            if name == "login":
                return self.send(200, "{}", cookie=login(self.client_address[0], d))
            if name == "logout":
                SESSIONS.pop(sid, None)
                return self.send(200, "{}", cookie="")
            self.send(200, json.dumps(action(name, d)))
        except Exception as e:
            self.send(200, json.dumps({"error": str(e)}))

    def log_message(self, *args):
        pass

if sys.argv[1] == "set-password":
    set_password(sys.stdin.readline().strip())
elif sys.argv[1] == "check":
    for k, v in check(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else 443).items():
        print(k, "OK" if v["ok"] else "FAIL", v["text"])
else:
    wp = int(os.environ.get("WEB_PORT", 8787))
    cert = os.environ["MMD_CERT_DIR"]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert + "/cert.pem", cert + "/key.pem")
    server = ThreadingHTTPServer(("0.0.0.0", wp), Handler)
    # دست‌دهی در رشته‌ی هر اتصال انجام می‌شود تا یک کلاینت کند بقیه را متوقف نکند
    server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    server.handle_error = lambda *a: None
    server.serve_forever()
MMDPY
cat > "$1/page.html" <<'MMDHTML'
<!doctype html><html lang="fa" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Mmd tunnel Star v1.0.1</title>
<style>
:root{--bg:#0a0f1e;--card:#121a2e;--line:#233050;--text:#e6ecff;--mute:#8a97b8;--a:#5eead4;--b:#818cf8;--bad:#fb7185}
*{box-sizing:border-box}body{margin:0;font-family:Vazirmatn,Tahoma,sans-serif;background:radial-gradient(900px 500px at 80% -10%,#1e2a5c,transparent),var(--bg);color:var(--text);min-height:100vh}
main{max-width:860px;margin:auto;padding:24px 16px 60px}
h1{margin:0;font-size:34px;direction:ltr;text-align:right;background:linear-gradient(90deg,var(--a),var(--b));-webkit-background-clip:text;background-clip:text;color:transparent}
.sub,small{color:var(--mute)}section{background:linear-gradient(180deg,#141d34,var(--card));border:1px solid var(--line);border-radius:18px;padding:20px;margin-top:18px;box-shadow:0 12px 30px #0006}
h2{font-size:17px;margin:0 0 14px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
label{font-size:12px;color:var(--mute)}select,input{width:100%;margin-top:5px;padding:11px 12px;border-radius:10px;border:1px solid var(--line);background:#0b1224;color:var(--text);direction:ltr;font-size:14px}
input:focus{outline:2px solid var(--b);border-color:transparent}
button{border:1px solid var(--line);background:#1b2544;color:var(--text);padding:11px 18px;border-radius:11px;cursor:pointer;font:inherit;margin:14px 0 0 8px}
button.main{border:0;background:linear-gradient(90deg,var(--a),var(--b));color:#07101f;font-weight:bold}button:disabled{opacity:.45;cursor:wait}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-top:16px}
.tile{border:1px solid var(--line);border-radius:14px;padding:14px;background:#0b1224}.tile b{display:block;font-size:20px;direction:ltr;text-align:right;margin-top:6px;color:var(--a);word-break:break-word}
.tile.bad b{color:var(--bad);font-size:13px}pre{direction:ltr;text-align:left;white-space:pre-wrap;word-break:break-all;background:#070c19;border:1px solid var(--line);border-radius:12px;padding:14px;font-size:12px;max-height:320px;overflow:auto}pre:empty{display:none}
[hidden]{display:none!important}#login{max-width:380px;margin:12vh auto 0}#login label{display:block;margin-top:10px}#login button{width:100%;margin-right:0}
</style>
<main><h1>Mmd tunnel Star v1.0.1</h1><div class="sub">آپلود از ایران · دانلود مستقیم از خارج · مدیریت از خارج</div>
<section id="login" hidden><h2>ورود</h2><form id="lf"><label>نام کاربری<input id="user" autocomplete="username" value="admin"></label><label>رمز<input id="password" type="password" autocomplete="current-password"></label><button class="main">ورود</button></form><pre id="r-login"></pre></section>
<div id="app" hidden>
<section><h2>۱. اتصال به 3x-ui <small>(یک بار)</small></h2><div class="grid"><label>آدرس پنل 3x-ui<input id="url" placeholder="https://127.0.0.1:2053/path"></label><label>توکن API<input id="token" type="password" autocomplete="off"></label><label>IP عمومی همین سرور خارج<input id="exit"></label></div><button class="main" onclick="connect(this)">اتصال</button><button onclick="load()">به‌روزرسانی فهرست</button><pre id="r-connect"></pre></section>
<section><h2>۲. ساخت تونل</h2><div class="grid"><label>IP سرور ایران<input id="iran"></label><label>پورت تونل (روی ایران)<input id="tport" inputmode="numeric" placeholder="443"></label><label>اینباند<select id="inbound" onchange="clients()"></select></label><label>کاربر<select id="client"></select></label></div>
<button class="main" onclick="go('create',this)">دریافت دستور سرور ایران</button><button onclick="navigator.clipboard.writeText($('r-create').textContent)">کپی دستور</button><pre id="r-create"></pre>
<small>دستور را یک بار روی سرور ایران اجرا کن، بعد مسیر را تست کن.</small><br><button onclick="go('check',this)">تست مسیر از طریق ایران</button><div class="tiles" id="r-check"></div></section>
<section><h2>۳. تست تأخیر و آپلود</h2><small>مسیر آپلود از طریق ایران را می‌سنجد. سرعت دانلود کاربر از اینجا قابل سنجش نیست.</small><br><button class="main" onclick="go('speed',this)">شروع تست</button><div class="tiles" id="r-speed"></div></section>
<section><h2>۴. لینک کاربر</h2><button class="main" onclick="go('link',this)">ساخت لینک</button><button onclick="navigator.clipboard.writeText($('r-link').textContent.split('\n')[0])">کپی لینک</button><pre id="r-link"></pre></section>
<section><h2>تغییر رمز</h2><div class="grid"><label>رمز فعلی<input id="old" type="password"></label><label>رمز جدید<input id="new" type="password"></label></div><button onclick="go('password',this)">تغییر</button><button onclick="logout()">خروج</button><pre id="r-password"></pre></section></div></main>
<script>
const $=i=>document.getElementById(i);let list=[];
function view(on){$('app').hidden=!on;$('login').hidden=on}
async function api(a,d){const r=await fetch('/'+a,{method:'POST',headers:{'X-MMD':'1'},body:JSON.stringify(d||{})});if(r.status==401)view(false);return r.json()}
function opts(el,items){el.textContent='';for(const[v,t]of items)el.add(new Option(t,v))}
function clients(){const i=list.find(x=>x.id==$('inbound').value);opts($('client'),(i?i.clients:[]).map(c=>[c,c]))}
async function load(){const j=await api('inbounds');if(j.error){$('r-connect').textContent=j.error;return}list=j.list;opts($('inbound'),list.map(x=>[x.id,x.name]));clients();if(j.tport)$('tport').value=j.tport;if(j.iran)$('iran').value=j.iran;
$('r-connect').textContent=list.length?'':'اینباند فعال VLESS + XHTTP + REALITY پیدا نشد.'}
$('lf').onsubmit=async e=>{e.preventDefault();const j=await api('login',{user:$('user').value,password:$('password').value});$('password').value='';if(j.error){$('r-login').textContent=j.error;return}$('r-login').textContent='';view(true);load()};
async function logout(){await api('logout');view(false)}
async function connect(btn){const d={url:$('url').value,token:$('token').value,exit:$('exit').value};btn.disabled=true;$('r-connect').textContent='در حال اتصال...';
let j=await api('connect',d);if(j.confirm&&confirm('گواهی 3x-ui معتبر عمومی نیست. اثرانگشت SHA-256:\n'+j.confirm+'\nآن را با گواهی سرور خارج مقایسه کن. تأیید می‌کنی؟'))j=await api('connect',{...d,pin:j.confirm});
btn.disabled=false;if(j.ok){$('token').value='';load()}else $('r-connect').textContent=j.error||'اتصال انجام نشد.'}
function tile(box,title,value,ok){const d=document.createElement('div');d.className='tile'+(ok?'':' bad');d.textContent=title;const b=document.createElement('b');b.textContent=value;d.appendChild(b);box.appendChild(d)}
async function go(a,btn){const d={iran:$('iran').value.trim(),tport:$('tport').value.trim(),inbound:$('inbound').value,client:$('client').value,old:$('old').value,new:$('new').value};
const box=$('r-'+a);box.textContent='در حال اجرا...';btn.disabled=true;let j;
try{j=await api(a,d)}catch(e){j={error:String(e)}}btn.disabled=false;box.textContent='';
if(j.error){if(box.tagName=='PRE')box.textContent=j.error;else tile(box,'خطا',j.error,false);return}
if(a=='check'){const n={ping:'پینگ',tcp:'اتصال TCP',tls:'دست‌دهی TLS'};for(const k in j)tile(box,n[k],j[k].text,j[k].ok)}
else if(a=='speed'){tile(box,'تأخیر',j.delay+' ms',true);tile(box,'آپلود',j.up+' Mbps',true)}
else box.textContent=j.link?j.link+'\n\n'+j.json:j.text}
api('inbounds').then(j=>{if(j.error!='وارد شو'){view(true);load()}});
</script></html>
MMDHTML
}

app() {
  command -v python3 >/dev/null || die "python3 نصب نیست."
  local d rc=0; d=$(mktemp -d)
  write_app "$d"
  MMD_SH=$(realpath "$0") python3 -I "$d/app.py" "$@" || rc=$?
  rm -rf "$d"; return $rc
}

get_xray() {
  need_root
  [[ $(uname -m) == x86_64 ]] || die "دانلود خودکار فقط برای x86_64 است. XRAY_BIN را تنظیم کن."
  local d; d=$(mktemp -d)
  if [[ -f ${1:-} ]]; then cp "$1" "$d/x.zip"; else
    curl -fL --retry 2 -o "$d/x.zip" https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip; fi
  echo "b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82  $d/x.zip" | sha256sum -c - || die "هش فایل Xray درست نیست."
  mkdir -p /usr/local/lib/mmd-tunnel
  python3 -I -c 'import sys,zipfile; open("/usr/local/lib/mmd-tunnel/xray","wb").write(zipfile.ZipFile(sys.argv[1]).read("xray"))' "$d/x.zip"
  chmod 755 /usr/local/lib/mmd-tunnel/xray; rm -rf "$d"; echo "Xray برای تست سرعت نصب شد."
}

etc=/etc/mmd-tunnel

new_password() {
  local p; p=$(python3 -c 'import secrets;print(secrets.token_urlsafe(12))')
  printf '%s\n' "$p" | MMD_CERT_DIR=$etc app set-password
  echo; echo "نام کاربری: admin"; echo "رمز (فقط همین یک بار نمایش داده می‌شود): $p"
}

custom_password() {
  need_root
  [[ -s $etc/cert.pem ]] || die "اول پنل را نصب کن."
  local p q
  read -r -s -p 'رمز جدید (حداقل ۸ نویسه): ' p; echo
  read -r -s -p 'تکرار رمز: ' q; echo
  [[ $p == "$q" ]] || die "دو رمز یکسان نیستند."
  ((${#p} >= 8)) || die "رمز کوتاه است."
  printf '%s\n' "$p" | MMD_CERT_DIR=$etc app set-password
  systemctl restart mmd-panel
  echo "رمز ذخیره شد. نام کاربری: admin"
}

setup_panel() {
  need_root
  mkdir -p $etc; chmod 700 $etc
  rm -f $etc/token
  [[ -s $etc/auth.json ]] || new_password
  [[ -s $etc/port ]] || echo "${WEB_PORT:-8787}" > $etc/port
  [[ -s $etc/cert.pem ]] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 \
      -subj /CN=mmd-tunnel -keyout $etc/key.pem -out $etc/cert.pem 2>/dev/null
  chmod 600 $etc/key.pem
}

panel_info() {
  need_root
  local ip; ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  echo
  echo "پنل MMD Tunnel:  https://${ip:-SERVER_IP}:$(cat $etc/port)/"
  echo "رمز را گم کرده‌ای؟ sudo mmd-tunnel reset-password"
  openssl x509 -in $etc/cert.pem -noout -fingerprint -sha256
}

install_self() {
  need_root
  [[ -f $0 ]] || die "اول فایل را دانلود کن، بعد اجرا کن."
  local t missing=()
  for t in python3 curl openssl; do command -v $t >/dev/null || missing+=($t); done
  command -v ping >/dev/null || missing+=(iputils-ping)
  if ((${#missing[@]})); then apt-get update && apt-get install -y "${missing[@]}" || echo "هشدار: نصب پیش‌نیازها کامل نشد."; fi
  [[ $(realpath "$0") == /usr/local/bin/mmd-tunnel ]] || install -m 0755 "$0" /usr/local/bin/mmd-tunnel
  setup_panel
  cat > /etc/systemd/system/mmd-panel.service <<UNIT
[Unit]
Description=MMD Tunnel web panel
After=network-online.target
[Service]
ExecStart=/usr/local/bin/mmd-tunnel web
Restart=on-failure
PrivateTmp=yes
[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable mmd-panel
  systemctl restart mmd-panel
  panel_info
}

remove() {
  need_root
  systemctl disable --now mmd-tunnel.socket 2>/dev/null || true
  systemctl stop mmd-tunnel.service 2>/dev/null || true
  rm -f $unit.socket $unit.service; systemctl daemon-reload; echo "تونل حذف شد."
}

menu() {
  need_root
  local c a b l
  while true; do
    printf '\n=== Mmd tunnel Star v1.0.1 ===\n1) تست مسیر تا خارج (قبل از ساخت)\n2) ساخت تونل (سرور ایران)\n3) پنل وب\n4) ساخت لینک کاربر\n5) وضعیت\n6) نصب Xray برای تست سرعت\n7) حذف تونل\n8) حذف کامل برنامه\n9) تعیین رمز دلخواه پنل\n0) خروج\n'
    read -r -p 'انتخاب: ' c || break
    case $c in
      1) read -r -p 'IP سرور خارج: ' a; read -r -p 'پورت [443]: ' b; app check "$a" "${b:-443}" || true ;;
      2) read -r -p 'IP سرور خارج: ' a; read -r -p 'پورت اینباند خارج [443]: ' b; read -r -p 'پورت ورودی ایران [همان]: ' l
         (iran "$a" "${b:-443}" "${l:-${b:-443}}") || true ;;
      3) panel_info ;;
      4) (link) || true ;;
      5) bash "$0" status ;;
      6) bash "$0" get-xray || true ;;
      7) bash "$0" remove || true ;;
      8) bash "$0" remove || true; systemctl disable --now mmd-panel 2>/dev/null || true; rm -f /etc/systemd/system/mmd-panel.service; rm -rf /usr/local/bin/mmd-tunnel /usr/local/lib/mmd-tunnel /etc/mmd-tunnel; break ;;
      9) (custom_password) || true ;;
      0) break ;;
    esac
  done
}

case ${1:-} in
  ""|install) install_self ;;
  web) setup_panel
       WEB_PORT=$(cat $etc/port) MMD_CERT_DIR=$etc app web ;;
  info) panel_info ;;
  set-password) custom_password ;;
  reset-password) need_root; mkdir -p $etc; new_password; systemctl restart mmd-panel ;;
  menu) menu ;;
  check) shift; app check "$@" ;;
  get-xray) get_xray "${2:-}" ;;
  iran) shift; iran "$@" ;;
  link) link ;;
  status) systemctl status mmd-tunnel.socket mmd-tunnel.service --no-pager || true ;;
  remove) remove ;;
  *) echo "دستورها: install | info | set-password | reset-password | menu | web | check | get-xray | iran | link | status | remove" ;;
esac
