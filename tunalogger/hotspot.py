"""Misafir internet portalı: SMS doğrulaması (Posta Güvercini) ve FortiGate için küçük RADIUS sunucusu.

Yönetim panelinden ayrı süreç ve ayrı porttur; misafir ağından yalnızca bu porta erişim gerekir."""
import hashlib
import hmac
import json
import logging
import re
import secrets
import socket
import struct
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from cheroot import wsgi
from cheroot.ssl.builtin import BuiltinSSLAdapter
from flask import Flask, g, make_response, render_template_string, request

from . import settings
from .common import HOTSPOT, RawWriter, now, raw_line, setup_logging, write_json

log = logging.getLogger("hotspot")
CODE_TTL, CODE_TRIES, RESEND, PASS_TTL, SESSION_TTL = 300, 5, 60, 120, 1800


# ---------- SMS ----------
def phone_of(s):
    """Türkiye cep numarası -> 5XXXXXXXXX, değilse None."""
    d = re.sub(r"\D", "", s)
    d = re.sub(r"^(0090|90|0)", "", d)
    return d if re.fullmatch(r"5\d{9}", d) else None


def send_sms(cfg, sms, phone, text):
    """Posta Güvercini JSON OTP servisi. StatusCode 200 dışındaki her yanıt hatadır."""
    if not sms["user"] or not sms["password"]:
        raise RuntimeError("Posta Güvercini hesabı tanımlı değil")
    body = json.dumps({"Message": text, "Receivers": [phone], "Username": sms["user"], "Password": sms["password"]}).encode()
    req = urllib.request.Request(cfg.hotspot["sms_url"], body, {"Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            d = json.loads(r.read(1 << 20))
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Posta Güvercini HTTP {e.code}") from None
    except (OSError, ValueError) as e:
        raise RuntimeError(f"Posta Güvercini'ye ulaşılamadı: {e}") from None
    if d.get("StatusCode") != 200:
        raise RuntimeError(f"Posta Güvercini {d.get('StatusCode')}: {str(d.get('StatusDescription'))[:200]}")
    return ((d.get("Result") or [{}])[0] or {}).get("MessageId") or ""


# ---------- ortak durum ----------
class Guests:
    def __init__(self, cfg):
        self.cfg, self.lock = cfg, threading.RLock()
        self.sessions, self.codes, self.passwords, self.known = {}, {}, {}, {}
        self.sent = []  # (zaman, telefon, cihaz)
        self.sms_error, self.sms_error_at = None, 0
        self.writer, self.wlock = RawWriter(cfg.raw), threading.Lock()

    def record(self, event, ses, phone="", name="", detail=""):
        """Her adım imzalı arşive girer; telefon-kişi-cihaz eşlemesi 5651 talebinde buradan çıkar."""
        t, q = now(), lambda v: re.sub(r'["\\\r\n\t]', " ", str(v or ""))[:300]
        kv = {"event": event, "phone": phone, "name": name, "mac": ses["mac"], "ip": ses["ip"], "ssid": ses["ssid"], "gateway": ses["gateway"],
              "detail": f"{detail} istemci={ses['remote']}".strip()}
        line = raw_line(t.isoformat(timespec="milliseconds"), "portal", ('type="hotspot" ' + " ".join(f'{k}="{q(v)}"' for k, v in kv.items())).encode())
        with self.wlock:
            self.writer.write(HOTSPOT, t.strftime("%Y-%m-%d %H"), [line])

    def clean(self):
        t = time.time()
        if t - self.sms_error_at > 3600:
            self.sms_error = None
        with self.lock:
            self.sent = [x for x in self.sent if t - x[0] < 86400]
            for d in (self.sessions, self.codes, self.passwords, self.known):
                for k in [k for k, v in d.items() if v["until"] < t]:
                    del d[k]

    def reserve(self, hs, phone, device):
        """Sınırlar uygunsa gönderim hakkını ayırır (SMS kredisini tüketme saldırısına karşı); değilse hata metni döner."""
        t = time.time()
        with self.lock:
            mine = [x for x in self.sent if x[1] == phone and t - x[0] < 86400]
            if mine and t - mine[-1][0] < RESEND:
                return f"Yeni kod için {int(RESEND - t + mine[-1][0]) + 1} saniye bekleyin."
            if len(mine) >= hs["daily_per_phone"] or sum(x[2] == device and t - x[0] < 86400 for x in self.sent) >= hs["daily_per_phone"] * 2:
                return "Günlük SMS sınırına ulaşıldı. Yarın yeniden deneyin."
            if sum(t - x[0] < 3600 for x in self.sent) >= hs["hourly_total"]:
                log.error("Saatlik SMS sınırı doldu")
                return "Sistem şu anda yoğun. Lütfen daha sonra deneyin."
            self.sent.append((t, phone, device))
        return None

    def issue(self, phone):
        """FortiGate'in RADIUS ile soracağı tek kullanımlık parola."""
        pw = secrets.token_urlsafe(18)
        with self.lock:
            self.passwords[pw] = {"user": "90" + phone, "until": time.time() + PASS_TTL}
        return "90" + phone, pw

    def redeem(self, user, pw):
        with self.lock:
            p = self.passwords.get(pw)
            if not p or p["until"] < time.time() or p["user"] != user:
                return False
            del self.passwords[pw]
            return True


# ---------- RADIUS ----------
def attr(t, v):
    return bytes([t, len(v) + 2]) + v


def radius_reply(g_, hs, packet):
    """Access-Request (PAP) -> yanıt baytları; geçersiz pakete None (sessizce atılır)."""
    if len(packet) < 20:
        return None
    code, ident, length = struct.unpack("!BBH", packet[:4])
    if code != 1 or not 20 <= length <= min(4096, len(packet)):
        return None
    packet, secret = packet[:length], hs["radius_secret"].encode()
    auth, attrs, i = packet[4:20], {}, 20
    while i < length:
        if i + 2 > length or packet[i + 1] < 2 or i + packet[i + 1] > length:
            return None
        attrs.setdefault(packet[i], (packet[i + 2:i + packet[i + 1]], i))
        i += packet[i + 1]
    if 80 in attrs:  # Message-Authenticator
        v, at = attrs[80]
        if len(v) != 16 or not hmac.compare_digest(hmac.new(secret, packet[:at + 2] + bytes(16) + packet[at + 18:], "md5").digest(), v):
            log.warning("RADIUS imzası uyuşmuyor: FortiGate'teki anahtar farklı olabilir")
            return None
    user, enc = attrs.get(1, (b"",))[0], attrs.get(2, (b"",))[0]
    pw, prev = b"", auth
    if enc and len(enc) % 16 == 0 and len(enc) <= 128:
        for n in range(0, len(enc), 16):
            pw += bytes(a ^ b for a, b in zip(enc[n:n + 16], hashlib.md5(secret + prev).digest()))
            prev = enc[n:n + 16]
    ok = g_.redeem(user.decode("utf-8", "replace"), pw.rstrip(b"\0").decode("utf-8", "replace"))
    body = b""
    if ok:
        group = hs["group"].encode()
        body = attr(27, struct.pack("!I", hs["session_hours"] * 3600)) + attr(26, struct.pack("!I", 12356) + attr(1, group))  # Fortinet-Group-Name
    head = struct.pack("!BBH", 2 if ok else 3, ident, 20 + 18 + len(body))
    # Message-Authenticator ilk öznitelik: Blast-RADIUS (CVE-2024-3596) önlemi
    ma = hmac.new(secret, head + auth + attr(80, bytes(16)) + body, "md5").digest()
    body = attr(80, ma) + body
    return head + hashlib.md5(head + auth + body + secret).digest() + body


def radius_server(cfg, guests, stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((cfg.hotspot["bind"], cfg.hotspot["radius_port"]))
    s.settimeout(1)
    cache = {}
    while not stop.is_set():
        try:
            data, addr = s.recvfrom(4096)
        except TimeoutError:
            continue
        except OSError:
            continue  # Windows: önceki yanıtın hedefi kapalıysa
        try:
            hs = settings.load(cfg)["hotspot"]
            if addr[0] not in cfg.sources and addr[0] not in hs["gateways"]:
                log.warning("Tanımsız RADIUS istemcisi: %s", addr[0])
                continue
            if not hs["radius_secret"]:
                continue
            t, key = time.time(), (addr, data[:20])
            cache = {k: v for k, v in cache.items() if t - v[0] < 30}
            if key not in cache:  # yeniden iletilen istek aynı yanıtı alır; parola tek kullanımlıktır
                cache[key] = (t, radius_reply(guests, hs, data))
            if cache[key][1]:
                s.sendto(cache[key][1], addr)
        except Exception:
            log.exception("RADIUS isteği işlenemedi")
    s.close()


# ---------- portal ----------
PAGE = """<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Misafir internet</title><style nonce="{{ nonce }}">
:root{color-scheme:light dark;--p:#f3f5f7;--s:#fff;--i:#191919;--m:#5d6670;--l:#c9d0d7;--a:#1b64be;--e:#c22f30}
@media(prefers-color-scheme:dark){:root{--p:#111315;--s:#191919;--i:#efefef;--m:#a3abb3;--l:#454b52;--a:#2f74cc;--e:#ff8583}}
*{box-sizing:border-box}body{margin:0;background:var(--p);color:var(--i);font:16px/1.5 system-ui,"Segoe UI",sans-serif}
main{max-width:420px;margin:0 auto;padding:28px 20px}h1{font-size:22px;margin:0 0 4px}p{margin:0 0 16px}.m{color:var(--m);font-size:14px}
label{display:block;font-weight:600;margin:16px 0 0}label small{font-weight:400;color:var(--m)}
input:not([type=checkbox]){display:block;width:100%;font:inherit;padding:12px;margin-top:6px;border:1px solid var(--l);border-radius:8px;background:var(--s);color:var(--i)}
.c{display:flex;gap:10px;font-weight:400;font-size:14px}.c input{width:20px;height:20px;flex:none}
button{width:100%;font:inherit;font-weight:600;padding:13px;margin-top:20px;border:0;border-radius:8px;background:var(--a);color:#fff}
button.b{background:none;color:var(--i);border:1px solid var(--l);margin-top:10px}.e{color:var(--e);font-weight:600}
#k{letter-spacing:.3em;font-size:22px}</style></head><body><main><h1>{{ company or "Misafir internet" }}</h1>
{% if step == "yok" %}<p>Bu sayfa misafir ağına bağlandığınızda kendiliğinden açılır. Wi-Fi bağlantınızı kapatıp yeniden açın.</p>
<p class="m">Please reconnect to the guest Wi-Fi.</p>
{% elif step == "bilgi" %}<p class="m">İnternete bağlanmak için telefonunuzu doğrulayın. <span lang="en">Verify your phone to get online.</span></p>
{% if error %}<p class="e" role="alert">{{ error }}</p>{% endif %}
<form method="post" action="/kod"><input type="hidden" name="s" value="{{ sid }}">
<label>Ad soyad <small lang="en">Full name</small><input name="name" autocomplete="name" required maxlength="60" value="{{ name }}"></label>
<label>Cep telefonu <small lang="en">Turkish mobile number</small><input name="phone" type="tel" autocomplete="tel" required maxlength="20" placeholder="05XX XXX XX XX" value="{{ phone }}"></label>
<label class="c"><input type="checkbox" name="ok" value="1" required><span>{{ terms }}</span></label>
<button>Kod gönder</button></form>
{% elif step == "kod" %}<p><b>0{{ phone }}</b> numarasına gönderilen 6 haneli kodu girin.</p>
{% if error %}<p class="e" role="alert">{{ error }}</p>{% endif %}
<form method="post" action="/dogrula"><input type="hidden" name="s" value="{{ sid }}">
<label>Doğrulama kodu <small lang="en">Code</small><input id="k" name="code" inputmode="numeric" autocomplete="one-time-code" required maxlength="6" autofocus></label>
<button>Bağlan</button></form>
<form method="post" action="/kod"><input type="hidden" name="s" value="{{ sid }}"><input type="hidden" name="again" value="1"><button class="b">Kodu yeniden gönder</button></form>
<form method="get" action="/numara"><input type="hidden" name="s" value="{{ sid }}"><button class="b">Numarayı değiştir</button></form>
{% elif step == "tekrar" %}<p>Bu cihaz bugün doğrulandı.</p>
<form method="post" action="/tekrar"><input type="hidden" name="s" value="{{ sid }}"><button>İnternete bağlan</button></form>
{% else %}<p>Numaranız doğrulandı, bağlanıyorsunuz.</p>
<form id="f" method="post" action="{{ post }}"><input type="hidden" name="magic" value="{{ magic }}"><input type="hidden" name="username" value="{{ user }}">
<input type="hidden" name="password" value="{{ pw }}"><button>İnternete bağlan</button></form><script nonce="{{ nonce }}">document.getElementById("f").submit()</script>
{% endif %}</main></body></html>"""


def create_app(cfg, guests):
    app = Flask(__name__, static_folder=None)
    app.config["MAX_CONTENT_LENGTH"] = 16384
    load = lambda: settings.load(cfg)

    def page(step, status=200, **kw):
        g.gw = kw.get("post", "")
        hs = load()["hotspot"]
        g.nonce = secrets.token_urlsafe(12)
        kw = {"error": "", "name": "", "phone": "", "sid": ""} | kw
        return make_response(render_template_string(PAGE, step=step, company=hs["company"], terms=hs["terms"], nonce=g.nonce, **kw), status)

    @app.after_request
    def headers(r):
        u = urllib.parse.urlsplit(g.get("gw") or "")
        target = f" {u.scheme}://{u.netloc}" if u.netloc else ""
        n = g.get("nonce", "")
        r.headers.update({
            "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": f"default-src 'none'; style-src 'nonce-{n}'; script-src 'nonce-{n}'; form-action 'self'{target}; frame-ancestors 'none'; base-uri 'none'"})
        return r

    def session_of():
        with guests.lock:
            s = guests.sessions.get(request.values.get("s", ""))
        return s if s and s["until"] > time.time() else None

    def gateway(url, allowed):
        """Parola yalnızca tanımlı FortiGate'e gönderilir; adres çubuğundan başka sunucu verilemez."""
        try:
            u = urllib.parse.urlsplit(url)
            ok = u.scheme in ("http", "https") and u.hostname in allowed and u.path == "/fgtauth" and not (u.username or u.query or u.fragment)
            return f"{u.scheme}://{u.hostname}{f':{u.port}' if u.port else ''}/fgtauth" if ok else None
        except ValueError:
            return None

    @app.get("/")
    @app.get("/portal")
    def start():
        hs, a = load()["hotspot"], request.args
        post = gateway(a.get("post", ""), hs["gateways"])
        magic = a.get("magic", "")
        if not post or not re.fullmatch(r"[\w.+/=-]{4,200}", magic):
            if a.get("post"):
                log.warning("Portal isteği reddedildi, FortiGate adresi ayarlarda yok: %s", a["post"][:200])
            return page("yok")
        sid = secrets.token_urlsafe(18)
        s = {"post": post, "magic": magic, "mac": a.get("usermac", "")[:20].lower(), "ip": (a.get("userip") or request.remote_addr or "")[:45], "ssid": a.get("ssid", "")[:64],
             "gateway": urllib.parse.urlsplit(post).hostname, "remote": request.remote_addr or "", "until": time.time() + SESSION_TTL}
        s["device"] = s["mac"] or s["ip"]  # FortiAP dışındaki AP'lerde yönlendirme MAC taşımayabilir; MAC o zaman DHCP kaydından bulunur
        with guests.lock:
            if len(guests.sessions) >= 20000:
                return page("yok", 503)
            guests.sessions[sid] = s
            k = guests.known.get(request.cookies.get("misafir", ""))
        if k and k["device"] == s["device"]:
            s["known"] = k
            return page("tekrar", sid=sid)
        return page("bilgi", sid=sid)

    @app.get("/numara")
    def change():
        s = session_of()
        return page("bilgi", sid=request.args["s"], name=s.get("name", "")) if s else page("yok")

    @app.post("/kod")
    def code():
        s, f, st = session_of(), request.form, load()
        if not s:
            return page("yok")
        sid = f["s"]
        if f.get("again"):
            name, phone = s.get("name"), s.get("phone")
            if not phone:
                return page("bilgi", sid=sid)
        else:
            name, phone = " ".join(f.get("name", "").split()), phone_of(f.get("phone", ""))
            back = lambda e: page("bilgi", sid=sid, error=e, name=name, phone=f.get("phone", ""))
            if len(name) > 60 or not re.fullmatch(r"[^\W\d_]{2,}([ .'’-]+[^\W\d_]+)+\.?", name):
                return back("Adınızı ve soyadınızı yazın.")
            if not phone:
                return back("Geçerli bir Türkiye cep telefonu numarası yazın.")
            if not f.get("ok"):
                return back("Devam etmek için metni onaylayın.")
            s["name"], s["phone"] = name, phone
        if err := guests.reserve(st["hotspot"], phone, s["device"]):
            return page("kod" if sid in guests.codes else "bilgi", sid=sid, error=err, name=name, phone=phone)
        num = f"{secrets.randbelow(10 ** 6):06d}"
        try:
            mid = send_sms(cfg, st["sms"], phone, st["sms"]["text"].replace("{firma}", st["hotspot"]["company"]).replace("{kod}", num).strip())
        except RuntimeError as e:
            guests.sms_error, guests.sms_error_at = str(e), time.time()
            log.error("SMS gönderilemedi: %s", e)
            guests.record("sms-hata", s, "90" + phone, name, e)
            return page("bilgi", sid=sid, error="SMS gönderilemedi. Lütfen biraz sonra yeniden deneyin.", name=name, phone=phone)
        guests.sms_error = None
        with guests.lock:
            guests.codes[sid] = {"code": num, "tries": 0, "phone": phone, "name": name, "until": time.time() + CODE_TTL}
        guests.record("sms", s, "90" + phone, name, f"mesaj={mid}")
        return page("kod", sid=sid, phone=phone)

    def connect(s, phone, name, event):
        guests.record(event, s, "90" + phone, name)
        user, pw = guests.issue(phone)
        return page("bitti", post=s["post"], magic=s["magic"], user=user, pw=pw)

    @app.post("/dogrula")
    def verify():
        s = session_of()
        if not s:
            return page("yok")
        sid = request.form["s"]
        with guests.lock:
            c = guests.codes.get(sid)
            if not c or c["until"] < time.time() or c["tries"] >= CODE_TRIES:
                guests.codes.pop(sid, None)
                return page("bilgi", sid=sid, error="Kodun süresi doldu. Yeni kod isteyin.", name=s.get("name", ""), phone=s.get("phone", ""))
            c["tries"] += 1
            ok = hmac.compare_digest(c["code"].encode(), re.sub(r"\D", "", request.form.get("code", "")).encode())
            if ok:
                del guests.codes[sid]
        if not ok:
            return page("kod", sid=sid, phone=c["phone"], error="Kod hatalı.")
        r = connect(s, c["phone"], c["name"], "dogrulandi")
        # Bağlantı koparsa aynı tarayıcı aynı cihazda yeniden SMS beklemez
        tok, hours = secrets.token_urlsafe(24), load()["hotspot"]["session_hours"]
        with guests.lock:
            guests.known[tok] = {"phone": c["phone"], "name": c["name"], "device": s["device"], "until": time.time() + hours * 3600}
        r.set_cookie("misafir", tok, max_age=hours * 3600, httponly=True, samesite="Lax", secure=request.is_secure)
        return r

    @app.post("/tekrar")
    def again():
        s = session_of()
        k = s and s.get("known")
        if not k or k["until"] < time.time():
            return page("yok")
        return connect(s, k["phone"], k["name"], "yeniden")

    return app


def main(cfg, stop):
    setup_logging(cfg, "hotspot")
    guests, h = Guests(cfg), cfg.hotspot
    srv = wsgi.Server((h["bind"], h["port"]), create_app(cfg, guests), numthreads=16, server_name="portal")
    if h["cert"]:
        srv.ssl_adapter = BuiltinSSLAdapter(h["cert"], h["key"])

    def housekeeping():
        while not stop.wait(15 if guests.sessions else 5):
            guests.clean()
            heartbeat()
        srv.stop()

    def heartbeat():
        s = settings.load(cfg)
        hs = s["hotspot"]
        missing = [t for ok, t in ((hs["gateways"], "FortiGate adresi"), (hs["radius_secret"], "RADIUS anahtarı"),
                                   (s["sms"]["user"] and s["sms"]["password"], "Posta Güvercini hesabı"), (hs["company"], "firma adı")) if not ok]
        write_json(cfg.state / "hotspot.json", {"time": now().isoformat(timespec="seconds"), "sms_error": guests.sms_error, "missing": missing})
    heartbeat()
    threading.Thread(target=housekeeping, daemon=True).start()
    threading.Thread(target=radius_server, args=(cfg, guests, stop), daemon=True).start()
    log.info("Portal: port %s (%s), RADIUS: %s/udp", h["port"], "HTTPS" if h["cert"] else "HTTP", h["radius_port"])
    srv.start()
