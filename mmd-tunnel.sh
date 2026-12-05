#!/usr/bin/env bash
# MMD Tunnel: آپلود از ایران، دانلود مستقیم از خارج (VLESS + XHTTP + REALITY)
# اجرا: sudo bash mmd-tunnel.sh   (آدرس پنل بعد از نصب: sudo mmd-tunnel info)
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
import hmac, json, os, re, secrets, shutil, socket, ssl, statistics, subprocess, sys, tempfile, time
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SH = os.environ["MMD_SH"]
HERE = os.path.dirname(os.path.abspath(__file__))
TOKEN = os.environ.get("MMD_TOKEN") or secrets.token_urlsafe(24)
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
            down = curl(SPEED + "/__down?bytes=10000000")
            blob = os.path.join(tmp, "up.bin")
            with open(blob, "wb") as f:
                f.write(os.urandom(4_000_000))
            up = curl(SPEED + "/__up", "--data-binary", "@" + blob, "-H", "Content-Type: application/octet-stream")
        finally:
            proc.terminate()
            proc.wait(timeout=5)
    return {"delay": round(statistics.median(delays)), "down": round(down[1] * 8 / 1e6, 1), "up": round(up[2] * 8 / 1e6, 1)}

def action(name, d):
    if name == "xray":
        with tempfile.TemporaryDirectory() as tmp:
            args = ["get-xray"]
            if d.get("file"):
                args.append(os.path.join(tmp, "x.zip"))
                with open(args[1], "wb") as f:
                    f.write(base64.b64decode(d["file"]))
            return {"text": run_sh(args)[1]}
    if name == "check":
        return check(d.get("EXIT_IP"), d.get("EXIT_PORT") or 443, d.get("SNI"))
    if name == "speed":
        return speed(d)
    if name == "link":
        with tempfile.TemporaryDirectory() as tmp:
            out, cfg = make_link(d, tmp)
        return {"link": next(l for l in out.splitlines() if l.startswith("vless://")), "json": json.dumps(cfg, indent=2)}
    if name == "create":
        p = str(port(d.get("EXIT_PORT") or 443))
        code, out = run_sh(["iran", host(d.get("EXIT_IP")), p, str(port(d.get("IRAN_PORT") or p))])
        return {"text": out}
    if name in ("status", "remove"):
        return {"text": run_sh([name])[1]}
    raise ValueError("دستور ناشناخته")

class Handler(BaseHTTPRequestHandler):
    timeout = 60

    def send(self, code, body, kind="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        with open(os.path.join(HERE, "page.html")) as f:
            self.send(200, f.read(), "text/html")

    def do_POST(self):
        if not hmac.compare_digest(self.headers.get("X-Token", "").encode(), TOKEN.encode()):
            return self.send(403, json.dumps({"error": "توکن نادرست است"}))
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 0 <= size <= (60_000_000 if self.path == "/xray" else 20000):
                raise ValueError("درخواست نامعتبر")
            self.send(200, json.dumps(action(self.path[1:], json.loads(self.rfile.read(size)))))
        except Exception as e:
            self.send(200, json.dumps({"error": str(e)}))

    def log_message(self, *args):
        pass

if sys.argv[1] == "check":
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
<!doctype html><html lang="fa" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>MMD Tunnel</title>
<style>
:root{--bg:#0a0f1e;--card:#121a2e;--line:#233050;--text:#e6ecff;--mute:#8a97b8;--a:#5eead4;--b:#818cf8;--bad:#fb7185}
*{box-sizing:border-box}body{margin:0;font-family:Vazirmatn,Tahoma,sans-serif;background:radial-gradient(900px 500px at 80% -10%,#1e2a5c,transparent),var(--bg);color:var(--text);min-height:100vh}
main{max-width:860px;margin:auto;padding:24px 16px 60px}
h1{margin:0;font-size:34px;direction:ltr;text-align:right;background:linear-gradient(90deg,var(--a),var(--b));-webkit-background-clip:text;background-clip:text;color:transparent}
.sub,small{color:var(--mute)}section{background:linear-gradient(180deg,#141d34,var(--card));border:1px solid var(--line);border-radius:18px;padding:20px;margin-top:18px;box-shadow:0 12px 30px #0006}
h2{font-size:17px;margin:0 0 14px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px}
label{font-size:12px;color:var(--mute)}input{width:100%;margin-top:5px;padding:11px 12px;border-radius:10px;border:1px solid var(--line);background:#0b1224;color:var(--text);direction:ltr;font-size:14px}
input:focus{outline:2px solid var(--b);border-color:transparent}
button{border:1px solid var(--line);background:#1b2544;color:var(--text);padding:11px 18px;border-radius:11px;cursor:pointer;font:inherit;margin:14px 0 0 8px}
button.main{border:0;background:linear-gradient(90deg,var(--a),var(--b));color:#07101f;font-weight:bold}button:disabled{opacity:.45;cursor:wait}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin-top:16px}
.tile{border:1px solid var(--line);border-radius:14px;padding:14px;background:#0b1224}.tile b{display:block;font-size:20px;direction:ltr;text-align:right;margin-top:6px;color:var(--a);word-break:break-word}
.tile.bad b{color:var(--bad);font-size:13px}pre{direction:ltr;text-align:left;white-space:pre-wrap;word-break:break-all;background:#070c19;border:1px solid var(--line);border-radius:12px;padding:14px;font-size:12px;max-height:320px;overflow:auto}pre:empty{display:none}
</style>
<main><h1>MMD Tunnel</h1><div class="sub">آپلود از ایران · دانلود مستقیم از خارج</div>
<section><h2>مشخصات تونل</h2><div class="grid" id="form"></div><small>مقدارها از اینباند 3x-ui برداشته می‌شوند و فقط در همین مرورگر نگه داشته می‌شوند.</small></section>
<section><h2>Xray برای تست سرعت <small>(یک بار)</small></h2><small>اگر سرور به GitHub وصل نیست، فایل Xray-linux-64.zip نسخه v26.11.9 را انتخاب کن.</small><input type="file" id="zip" accept=".zip"><button onclick="go('xray',this)">نصب Xray</button><pre id="r-xray"></pre></section>
<section><h2>۱. تست پیش از ساخت</h2><small>پینگ، اتصال TCP و دست‌دهی TLS از همین سرور تا خارج.</small><br><button class="main" onclick="go('check',this)">تست مسیر</button><div class="tiles" id="r-check"></div></section>
<section><h2>۲. ساخت تونل <small>(فقط سرور ایران)</small></h2><button class="main" onclick="go('create',this)">ساخت تونل</button><button onclick="go('status',this)">وضعیت</button><button onclick="confirm('تونل حذف شود؟')&&go('remove',this)">حذف</button><pre id="r-create"></pre></section>
<section><h2>۳. پینگ و تست سرعت تونل</h2><small>از داخل خود تونل؛ حدود ۱۴ مگابایت ترافیک مصرف می‌کند. سرعت از دید این سرور است، نه اینترنت کاربر.</small><br><button class="main" onclick="go('speed',this)">شروع تست</button><div class="tiles" id="r-speed"></div></section>
<section><h2>۴. لینک کاربر</h2><button class="main" onclick="go('link',this)">ساخت لینک</button><pre id="r-link"></pre><button onclick="navigator.clipboard.writeText(document.getElementById('r-link').textContent.split('\n')[0])">کپی لینک</button></section></main>
<script>
const F={EXIT_IP:'IP سرور خارج',EXIT_PORT:'پورت اینباند خارج',IRAN_IP:'IP سرور ایران',IRAN_PORT:'پورت ورودی ایران',UUID:'UUID کاربر',SNI:'SNI',PUBLIC_KEY:'Public Key',SHORT_ID:'Short ID',XPATH:'Path'};
const $=i=>document.getElementById(i);let saved={};try{saved=JSON.parse(localStorage.mmd||'{}')}catch(e){}
for(const[k,t]of Object.entries(F)){const l=document.createElement('label');l.textContent=t;const i=document.createElement('input');i.id=k;i.value=saved[k]||(k.endsWith('PORT')?'443':'');l.appendChild(i);$('form').appendChild(l)}
function tile(box,title,value,ok){const d=document.createElement('div');d.className='tile'+(ok?'':' bad');d.textContent=title;const b=document.createElement('b');b.textContent=value;d.appendChild(b);box.appendChild(d)}
async function go(a,btn){const d={};for(const k in F)d[k]=$(k).value.trim();try{localStorage.mmd=JSON.stringify(d)}catch(e){}
if(a=='xray'&&$('zip').files[0])d.file=await new Promise(ok=>{const r=new FileReader();r.onload=()=>ok(r.result.split(',')[1]);r.readAsDataURL($('zip').files[0])});
const box=$('r-'+(['status','remove'].includes(a)?'create':a));box.textContent='در حال اجرا...';btn.disabled=true;let j;
try{j=await(await fetch('/'+a,{method:'POST',headers:{'X-Token':location.hash.slice(1)},body:JSON.stringify(d)})).json()}catch(e){j={error:String(e)}}
btn.disabled=false;box.textContent='';
if(j.error){if(box.tagName=='PRE')box.textContent=j.error;else tile(box,'خطا',j.error,false);return}
if(a=='check'){const n={ping:'پینگ',tcp:'اتصال TCP',tls:'دست‌دهی TLS'};for(const k in j)tile(box,n[k],j[k].text,j[k].ok)}
else if(a=='speed'){tile(box,'تأخیر از داخل تونل',j.delay+' ms',true);tile(box,'دانلود',j.down+' Mbps',true);tile(box,'آپلود',j.up+' Mbps',true)}
else box.textContent=j.link?j.link+'\n\n'+j.json:j.text}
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

setup_panel() {
  need_root
  mkdir -p $etc; chmod 700 $etc
  [[ -s $etc/token ]] || python3 -c 'import secrets;print(secrets.token_urlsafe(24))' > $etc/token
  [[ -s $etc/port ]] || echo "${WEB_PORT:-8787}" > $etc/port
  [[ -s $etc/cert.pem ]] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 \
      -subj /CN=mmd-tunnel -keyout $etc/key.pem -out $etc/cert.pem 2>/dev/null
  chmod 600 $etc/token $etc/key.pem
}

panel_info() {
  need_root
  local ip; ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  echo
  echo "پنل MMD Tunnel:  https://${ip:-SERVER_IP}:$(cat $etc/port)/#$(cat $etc/token)"
  echo "این آدرس مثل رمز است؛ به کسی نده."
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
    printf '\n=== MMD Tunnel ===\n1) تست مسیر تا خارج (قبل از ساخت)\n2) ساخت تونل (سرور ایران)\n3) پنل وب\n4) ساخت لینک کاربر\n5) وضعیت\n6) نصب Xray برای تست سرعت\n7) حذف تونل\n8) حذف کامل برنامه\n0) خروج\n'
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
      0) break ;;
    esac
  done
}

case ${1:-} in
  ""|install) install_self ;;
  web) setup_panel
       MMD_TOKEN=$(cat $etc/token) WEB_PORT=$(cat $etc/port) MMD_CERT_DIR=$etc app web ;;
  info) panel_info ;;
  menu) menu ;;
  check) shift; app check "$@" ;;
  get-xray) get_xray "${2:-}" ;;
  iran) shift; iran "$@" ;;
  link) link ;;
  status) systemctl status mmd-tunnel.socket mmd-tunnel.service --no-pager || true ;;
  remove) remove ;;
  *) echo "دستورها: install | info | menu | web | check | get-xray | iran | link | status | remove" ;;
esac
