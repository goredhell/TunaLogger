"""Yetkiler, DHCP ajanı, e-posta, hotspot + RADIUS ve canlı panel. Dış hizmetlerin hepsi yerel taklittir."""
import hashlib
import hmac
import http.server
import json
import os
import re
import socket
import socketserver
import ssl
import struct
import sys
import threading
import unittest
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).parent))
from test_core import Base  # noqa: E402

from tunalogger import fgapi, hotspot, settings  # noqa: E402
from tunalogger.common import now, raw_line  # noqa: E402
from tunalogger.indexer import Indexer  # noqa: E402
from tunalogger.parser import parse_forti  # noqa: E402
from tunalogger.queries import Query, Store  # noqa: E402
from tunalogger.web import create_app  # noqa: E402

PW = "deneme-parolasi-1"


def http_mock(reply, tls=None):
    """reply(handler, body) -> (durum, sözlük). Adresi ve kapatma işlevini döndürür."""
    class H(http.server.BaseHTTPRequestHandler):
        def do(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            st, d = reply(self, body)
            out = json.dumps(d).encode()
            self.send_response(st)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
        do_GET = do_POST = do

        def log_message(self, *a):
            pass
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(*tls)
        s.socket = ctx.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return f"http{'s' if tls else ''}://127.0.0.1:{s.server_port}", lambda: (s.shutdown(), s.server_close())


class Web(Base):
    def setUp(self):
        super().setUp()
        settings.set_account(self.cfg, "patron", PW, make_super=True)
        self.app = create_app(self.cfg)
        self.app.config["SESSION_COOKIE_SECURE"] = False

    def login(self, user, pw=PW):
        c = self.app.test_client()
        c.post_ = lambda p, b=None: c.post(p, json=b or {}, headers={"X-TunaLogger": "1"})
        r = c.post_("/api/login", {"user": user, "password": pw})
        return c, r.status_code


class MacLookup(Web):
    def test_mac_input_permission_and_csv(self):
        settings.set_account(self.cfg, "sorgucu", PW, perms=["sorgu"])
        settings.set_account(self.cfg, "dhcpci", PW, perms=["dhcp", "csv"])
        c, _ = self.login("sorgucu")
        for m in ("00:15:5D:00:00:02", "00155d000002", "0015.5d00.0002", "00-15-5D-00-00-02"):
            self.assertEqual(c.get(f"/api/mac/history?mac={m}").json, {"mac": "00:15:5d:00:00:02", "rows": []})
        self.assertEqual(c.get("/api/mac/traffic?mac=00155d000002").json, {"ips": [], "rows": []})
        for m in ("", "00:15:5D", "' OR 1=1 --"):
            self.assertEqual(c.get("/api/mac/history", query_string={"mac": m}).status_code, 400)
        self.assertEqual(c.get("/api/csv/mac?mac=00155d000002").status_code, 403)
        d, _ = self.login("dhcpci")
        for p in ("mac/history", "mac/traffic", "csv/mac", "csv/mac-trafik"):
            self.assertEqual(d.get(f"/api/{p}?mac=00155d000002").status_code, 403, p)
        s, _ = self.login("patron")
        for p in ("mac", "mac-trafik"):
            self.assertEqual(s.get(f"/api/csv/{p}?mac=00155d000002").status_code, 200)


class Permissions(Web):
    def test_every_endpoint_is_denied_by_default(self):
        settings.set_account(self.cfg, "bos", PW, perms=[])
        c, _ = self.login("bos")
        for rule in self.app.url_map.iter_rules():
            if not rule.rule.startswith("/api/") or rule.endpoint in ("login", "me", "logout", "password"):
                continue
            kinds = ("traffic", "web", "event", "dhcp", "hotspot") if "<kind>" in rule.rule else ("x",)
            for k in kinds:
                path = re.sub(r"<[^>]+>", k, rule.rule)
                r = c.post_(path) if "POST" in rule.methods else c.get(path)
                self.assertEqual(r.status_code, 403, path)

    def test_toggle(self):
        s, _ = self.login("patron")
        self.assertEqual(s.post_("/api/settings/account", {"name": "ali", "password": PW, "perms": ["dhcp"]}).status_code, 200)
        c, st = self.login("ali")
        self.assertEqual((st, c.get("/api/list/dhcp").status_code, c.get("/api/list/web").status_code, c.get("/api/csv/dhcp").status_code), (200, 200, 403, 403))
        s.post_("/api/settings/account", {"name": "ali", "perms": ["web", "kullanicilar"]})
        self.assertEqual((c.get("/api/list/dhcp").status_code, c.get("/api/list/web").status_code), (403, 200))  # açık oturumda hemen geçerli
        p = c.get("/api/person?name=x").json
        self.assertEqual((p["sites"], p["vpn"], p["events"]), ([], None, None))
        s.post_("/api/settings/account", {"name": "ali", "enabled": False})
        self.assertEqual(c.get("/api/me").status_code, 401)
        self.assertEqual(self.login("ali")[1], 401)

    def test_single_super(self):
        with self.assertRaises(settings.UserError):
            settings.set_account(self.cfg, "ikinci", PW, make_super=True)
        s, _ = self.login("patron")
        self.assertEqual(s.post_("/api/settings/account", {"name": "patron", "delete": True}).status_code, 400)
        self.assertEqual(s.post_("/api/settings/account", {"name": "patron", "enabled": False}).status_code, 400)
        self.assertEqual(s.get("/api/settings").json["accounts"], [{"name": "patron", "super": True, "perms": [], "enabled": True}])

    def test_secrets_never_returned(self):
        s, _ = self.login("patron")
        self.assertEqual(s.post_("/api/settings/smtp", {"host": "posta.example", "from": "a@b.example", "user": "u", "password": "GIZLI-DEGER"}).status_code, 200)
        self.assertNotIn("GIZLI-DEGER", s.get("/api/settings").text)
        s.post_("/api/settings/smtp", {"port": 465, "password": ""})
        self.assertEqual(settings.load(self.cfg)["smtp"]["password"], "GIZLI-DEGER")
        self.assertEqual(s.post_("/api/settings/smtp", {"security": "none"}).status_code, 400)


class Dhcp(Web):
    def setUp(self):
        super().setUp()
        self.cfg.dhcp.append({"name": "DC2"})

    def test_agent_protocol(self):
        tok = settings.new_agent_token(self.cfg, "DC2")
        c = self.app.test_client()
        t = now().replace(tzinfo=None)
        rec = lambda n: f"10,{t:%m/%d/%y,%H:%M:%S},Assign,10.9.0.{n},PC{n},00155D0000{n:02X},,1,0,,,,,,,,,0\r\n".encode()
        head, first = b"Baslik\r\n\r\n", rec(1)
        ident = hashlib.sha256(first.strip()).hexdigest()

        def push(off, data=b"", token=tok, file="DhcpSrvLog-Mon.log"):
            return c.post("/ingest/dhcp?" + urlencode({"name": "DC2", "file": file, "id": ident, "offset": off}), data=data, headers={"Authorization": "Bearer " + token})
        self.assertEqual(push(0, token="yanlis").status_code, 401)
        self.assertEqual(push(0, file="../../x").status_code, 400)
        body = head + first + rec(2) + b"10,yarim"
        self.assertEqual(push(0).json["offset"], 0)
        n = push(0, body).json["offset"]
        self.assertEqual(n, len(body) - 8)
        self.assertFalse(push(0, body).json["accepted"])  # aynı veri ikinci kez gelirse yazılmaz
        self.assertEqual(push(0).json["offset"], n)
        push(n, rec(3))
        lines = b"".join(p.read_bytes() for p in self.cfg.raw.glob("DC2/*/*.log")).count(b"\n")
        self.assertEqual(lines, 3)
        ix = Indexer(self.cfg)
        ix.collect_dhcp()
        self.assertIsNone(ix.dhcp_status["DC2"]["error"])
        p = self.cfg.state / "agent_DC2.json"
        p.write_text(json.dumps({"seen": (now() - timedelta(hours=1)).isoformat()}))
        ix.collect_dhcp()
        self.assertIn("haber yok", ix.dhcp_status["DC2"]["error"])

    def test_fortigate_lease_is_scoped_to_its_firewall(self):
        self.cfg.firewalls.append({"name": "FW2", "ips": ["127.0.0.3"]})
        t = self.day + timedelta(hours=8)
        for fw, mac in (("FW1", "02:aa:00:00:00:01"), ("FW2", "02:aa:00:00:00:02")):
            m = (f'date={t:%Y-%m-%d} time={t:%H:%M:%S} tz="+0300" logid="0100026001" type="event" subtype="system" logdesc="DHCP Ack log" '
                 f'interface="misafir" dhcp_msg="Ack" mac="{mac.upper()}" ip=10.1.0.20 lease=3600 hostname="tel"').encode()
            self.w.write(fw, t.strftime("%Y-%m-%d %H"), [raw_line(t.isoformat() + "+03:00", "x", m)])
        self.put(t + timedelta(hours=1))
        self.put(t + timedelta(hours=1), stream="FW2")
        Indexer(self.cfg).process_raw()
        rows = self.query().access()
        self.assertEqual({r["dev"]: r["mac"] for r in rows}, {"FW1": "02:aa:00:00:00:01", "FW2": "02:aa:00:00:00:02"})


class Smtp(socketserver.StreamRequestHandler):
    box, broken = [], False

    def handle(self):
        say = lambda s: self.wfile.write(s.encode() + b"\r\n")
        say("421 hayir" if Smtp.broken else "220 deneme")
        while line := self.rfile.readline():
            cmd = line[:4].upper()
            if cmd == b"DATA":
                say("354 devam")
                msg = b""
                while (x := self.rfile.readline()) != b".\r\n":
                    msg += x
                Smtp.box.append(msg)
                say("250 tamam")
            elif cmd == b"QUIT":
                say("221 gule gule")
                return
            else:
                say("250 tamam")


class Mail(Web):
    def setUp(self):
        super().setUp()
        Smtp.box, Smtp.broken = [], False
        self.srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Smtp)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        settings.update(self.cfg, "smtp", {"host": "127.0.0.1", "port": self.srv.server_address[1], "security": "none", "from": "f@firma.example"})
        settings.update(self.cfg, "mail", {"alert_to": ["it@firma.example"], "report_to": ["mudur@firma.example"], "report_hour": 1})

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        super().tearDown()

    def decoded(self, i=-1):
        import email
        m = email.message_from_bytes(Smtp.box[i])
        part = m.get_payload(0) if m.is_multipart() else m
        return str(email.header.make_header(email.header.decode_header(m["Subject"]))), part.get_payload(decode=True).decode()

    def test_alert_once_and_resolved(self):
        ix = Indexer(self.cfg)
        ix.status()
        self.assertEqual(len(Smtp.box), 1)
        self.assertIn("Log toplayıcı çalışmıyor", self.decoded()[1])
        ix.status()
        Indexer(self.cfg).status()  # yeniden başlatma aynı uyarıyı tekrar göndermez
        self.assertEqual(len(Smtp.box), 1)
        ix.notify([])
        self.assertIn("GİDERİLDİ: Log toplayıcı çalışmıyor", self.decoded()[1])

    def test_failure_is_retried(self):
        Smtp.broken = True
        ix = Indexer(self.cfg)
        ix.status()
        self.assertIn("eposta", ix.errors)
        Smtp.broken, ix.next_mail = False, 0
        ix.status()
        self.assertNotIn("eposta", ix.errors)
        self.assertIn("Log toplayıcı", self.decoded()[1])

    def test_daily_report_once(self):
        y = now().replace(hour=12, minute=0, second=0, microsecond=0, tzinfo=None) - timedelta(days=1)
        self.put(y)
        ix = Indexer(self.cfg)
        ix.process_raw()
        ix.daily()
        if now().hour < 1:
            self.skipTest("rapor saatinden önce")
        ix.report()
        ix.report()
        self.assertEqual(len(Smtp.box), 1)
        subject, text = self.decoded()
        self.assertIn(y.strftime("%d.%m.%Y"), subject)
        for x in ("ayse: 1,1 KB", "FW1: 1,1 KB, 1 oturum", "İmza: tamam"):
            self.assertIn(x, text)


class Hotspot(Base):
    GW = "http://10.50.0.1:1000/fgtauth"

    def setUp(self):
        super().setUp()
        self.sms, self.sms_reply = [], {"StatusCode": 200, "StatusDescription": "OK", "Result": [{"MessageId": "OT_1", "Receiver": ""}]}

        def reply(h, body):
            self.sms.append(json.loads(body))
            return 200, self.sms_reply
        url, self.close = http_mock(reply)
        self.cfg.hotspot["sms_url"] = url
        settings.update(self.cfg, "hotspot", {"company": "Örnek A.Ş.", "gateways": ["10.50.0.1"], "radius_secret": "yalniz-deneme-anahtari"})
        settings.update(self.cfg, "sms", {"user": "deneme", "password": "deneme"})
        self.g = hotspot.Guests(self.cfg)
        self.c = hotspot.create_app(self.cfg, self.g).test_client()

    def tearDown(self):
        self.close()
        super().tearDown()

    def open(self, **k):
        q = {"login": "", "post": self.GW, "magic": "0123abcd", "usermac": "02:AA:00:00:00:09", "userip": "10.50.0.77", "ssid": "Misafir"} | k
        r = self.c.get("/?" + urlencode(q))
        m = re.search(r'name="s" value="([^"]+)"', r.text)
        return r, m and m[1]

    def radius(self, user, pw, secret=b"yalniz-deneme-anahtari", sign=True):
        auth, raw = os.urandom(16), pw.encode()
        raw += b"\0" * (-len(raw) % 16)
        enc, prev = b"", auth
        for i in range(0, len(raw), 16):
            prev = bytes(a ^ b for a, b in zip(raw[i:i + 16], hashlib.md5(secret + prev).digest()))
            enc += prev
        body = hotspot.attr(1, user.encode()) + hotspot.attr(2, enc)
        head = lambda n: struct.pack("!BBH", 1, 7, 20 + n) + auth
        if sign:
            mac = hmac.new(secret, head(len(body) + 18) + body + hotspot.attr(80, bytes(16)), "md5").digest()
            body += hotspot.attr(80, mac)
        r = hotspot.radius_reply(self.g, settings.load(self.cfg)["hotspot"], head(len(body)) + body)
        if r:  # FortiGate'in yapacağı doğrulama
            self.assertEqual(hashlib.md5(r[:4] + auth + r[20:] + b"yalniz-deneme-anahtari").digest(), r[4:20])
            self.assertEqual(r[20:22], bytes([80, 18]))
            self.assertEqual(hmac.new(b"yalniz-deneme-anahtari", r[:4] + auth + r[20:22] + bytes(16) + r[38:], "md5").digest(), r[22:38])
        return r

    def test_full_flow(self):
        r, sid = self.open()
        self.assertIn("Örnek A.Ş.", r.text)
        r = self.c.post("/kod", data={"s": sid, "name": "ayşe demir", "phone": "0532 111 22 33", "ok": "1"})
        self.assertEqual(self.sms[0]["Receivers"], ["5321112233"])
        self.assertEqual(set(self.sms[0]), {"Message", "Receivers", "Username", "Password"})
        code = re.search(r"\d{6}", self.sms[0]["Message"])[0]
        bad = "000000" if code != "000000" else "111111"
        self.assertIn("Kod hatalı", self.c.post("/dogrula", data={"s": sid, "code": bad}).text)
        r = self.c.post("/dogrula", data={"s": sid, "code": code})
        f = dict(re.findall(r'name="(\w+)" value="([^"]+)"', r.text))
        self.assertIn(f'action="{self.GW}"', r.text)
        self.assertIn("form-action 'self' http://10.50.0.1:1000;", r.headers["Content-Security-Policy"])
        self.assertEqual((f["magic"], f["username"]), ("0123abcd", "905321112233"))
        self.assertIsNone(self.radius(f["username"], f["password"], secret=b"baska-bir-anahtar"))
        self.assertEqual(self.radius("905000000000", f["password"])[0], 3)
        a = self.radius(f["username"], f["password"])
        self.assertEqual(a[0], 2)
        self.assertIn(struct.pack("!I", 12356) + b"\x01\x09Misafir", a)
        self.assertEqual(self.radius(f["username"], f["password"])[0], 3)  # parola tek kullanımlık
        r, sid = self.open()  # aynı tarayıcı ve cihaz: SMS'siz
        self.assertIn('action="/tekrar"', r.text)
        self.assertIn("username", self.c.post("/tekrar", data={"s": sid}).text)
        self.assertNotIn('action="/tekrar"', self.open(usermac="02:AA:00:00:00:10")[0].text)
        Indexer(self.cfg).process_raw()
        t = now().replace(tzinfo=None)
        q = Query(Store(self.cfg), self.cfg.index, t - timedelta(hours=1), t)
        self.assertEqual([(x["event"], x["phone"], x["name"], x["mac"]) for x in q.hotspot()][::-1],
                         [(e, "905321112233", "ayşe demir", "02:aa:00:00:00:09") for e in ("sms", "dogrulandi", "yeniden")])
        self.assertEqual(q.hotspot_summary(), {"guests": 1, "sms": 1})

    def test_redirect_without_ap_fields(self):
        """FortiAP olmayan ağda usermac, userip ve ssid gelmeyebilir."""
        r = self.c.get(f"/?login&post={self.GW}&magic=0123abcd")
        sid = re.search(r'name="s" value="([^"]+)"', r.text)[1]
        self.c.post("/kod", data={"s": sid, "name": "Ali Veli", "phone": "5321112233", "ok": "1"})
        code = re.search(r"\d{6}", self.sms[0]["Message"])[0]
        self.assertIn("username", self.c.post("/dogrula", data={"s": sid, "code": code}).text)
        self.assertIn('action="/tekrar"', self.c.get(f"/?login&post={self.GW}&magic=4567abcd").text)
        self.assertIn(b'ip="127.0.0.1"', next(self.cfg.raw.glob("HOTSPOT/*/*.log")).read_bytes())

    def test_rejections(self):
        for post in ("http://kotu.example/fgtauth", "http://10.50.0.1@kotu.example/fgtauth", "javascript:alert(1)", "http://10.50.0.1:1000/baska", ""):
            self.assertIsNone(self.open(post=post)[1], post)
        _, sid = self.open()
        send = lambda **k: self.c.post("/kod", data={"s": sid, "name": "Ali Veli", "phone": "05321112233", "ok": "1"} | k).text
        self.assertIn("Geçerli bir Türkiye", send(phone="+1 202 555 0100"))
        self.assertIn("Adınızı", send(name="x"))
        self.assertIn("onaylayın", send(ok=""))
        self.assertNotIn("<script>alert", send(name='"><script>alert(1)</script>'))
        self.assertEqual(self.sms, [])
        send()
        self.assertIn("saniye bekleyin", send())
        self.assertEqual(len(self.sms), 1)
        code = re.search(r"\d{6}", self.sms[0]["Message"])[0]
        for _ in range(5):
            self.c.post("/dogrula", data={"s": sid, "code": "x"})
        self.assertIn("süresi doldu", self.c.post("/dogrula", data={"s": sid, "code": code}).text)  # 5 denemeden sonra doğru kod da geçmez

    def test_provider_error(self):
        self.sms_reply = {"StatusCode": 1020, "StatusDescription": "Hatali kullanici", "Result": None}
        _, sid = self.open()
        self.assertIn("SMS gönderilemedi", self.c.post("/kod", data={"s": sid, "name": "Ali Veli", "phone": "5321112233", "ok": "1"}).text)
        self.assertIn("1020", self.g.sms_error)

    def test_radius_garbage(self):
        hs = settings.load(self.cfg)["hotspot"]
        for p in (b"", b"\x01" * 19, b"\x01\x01\x00\x16" + b"a" * 16 + b"\x01\x00", b"\x01\x01\xff\xff" + b"a" * 16):
            self.assertIsNone(hotspot.radius_reply(self.g, hs, p))


class LivePanel(Web):
    def setUp(self):
        super().setUp()
        self.calls, self.old = [], False

        def reply(h, body):
            self.calls.append((h.path, h.headers["Authorization"]))
            if "resource/usage" in h.path:
                return 200, {"results": {"cpu": [{"current": 32}], "mem": [{"current": 76}], "session": [{"current": 1234}]}}
            if "system/interface" in h.path:
                n = len(self.calls)
                return 200, {"results": {"wan1": {"name": "wan1", "rx_bytes": n * 10 ** 6, "tx_bytes": n * 10 ** 5}, "lan": {"rx_bytes": 1, "tx_bytes": 1}}}
            if "realtime-statistics" in h.path:
                return 404, {}
            return 200, {"results": [{"srcip": "10.1.0.5", "sessions": 3, "tx_bandwidth": 10, "rx_bandwidth": 20, "sentbyte": 1, "rcvdbyte": 2},
                                     {"srcip": "10.1.0.6", "sessions": 1, "tx_bandwidth": 100, "rx_bandwidth": 200, "sentbyte": 1, "rcvdbyte": 2}]}
        k = self.cfg.keys
        self.url, self.close = http_mock(reply, (k / "server.crt", k / "server.key"))
        self.s, _ = self.login("patron")

    def tearDown(self):
        self.close()
        super().tearDown()

    def test_api_with_pinned_certificate(self):
        self.s.post_("/api/settings/fortigate", {"name": "FW1", "url": self.url, "token": "deneme-anahtar", "wan": []})
        p = self.s.post_("/api/settings/fortigate/probe", {"name": "FW1"}).json
        self.assertEqual((len(p["fingerprint"]), p["known"], self.calls), (64, False, []))  # onaydan önce anahtar gönderilmez
        r = self.s.post_("/api/settings/fortigate/probe", {"name": "FW1", "fingerprint": p["fingerprint"]}).json
        self.assertIn("CPU %32", r["result"])
        self.assertEqual(self.calls[0][1], "Bearer deneme-anahtar")
        self.assertNotIn("deneme-anahtar", "".join(c[0] for c in self.calls))
        d = self.s.get("/api/live/now?dev=FW1").json
        self.assertEqual((d["source"], d["cpu"], d["mem"], d["sessions"]), ("api", 32, 76, 1234))
        t = self.s.get("/api/live/top?dev=FW1&view=source&sort=bandwidth").json
        self.assertEqual([(x["name"], x["bps"]) for x in t["rows"]], [("10.1.0.6", 300), ("10.1.0.5", 30)])
        n = len(self.calls)
        self.s.get("/api/live/top?dev=FW1&view=source&sort=bandwidth")
        self.assertEqual(len(self.calls), n)  # kısa süreli önbellek
        settings.set_fortigate(self.cfg, "FW1", fingerprint="0" * 64)
        with self.assertRaises(fgapi.ApiError):
            fgapi.get(settings.load(self.cfg)["fortigates"]["FW1"], "/x")
        self.assertEqual(len(self.calls), n)  # sertifika değişirse anahtar gitmez
        settings.set_fortigate(self.cfg, "FW1", url="https://127.0.0.9")
        self.assertEqual(settings.load(self.cfg)["fortigates"]["FW1"]["token"], "")

    def test_log_fallback(self):
        t = now().replace(tzinfo=None) - timedelta(minutes=2)
        line = (f'date={t:%Y-%m-%d} time={t:%H:%M:%S} tz="+0300" logid="0100040704" type="event" subtype="system" action="perf-stats" cpu=26 mem=37 '
                'totalsession=583659 disk=1 bandwidth="6791090/6972658" setuprate=3441 msg="x"')
        self.w.write("FW1", t.strftime("%Y-%m-%d %H"), [raw_line(t.isoformat() + "+03:00", "x", line.encode())])
        self.put(t)
        u = (f'date={t:%Y-%m-%d} time={t:%H:%M:%S} tz="+0300" logid="0317013312" type="utm" subtype="webfilter" hostname="www.ornek.example" sessionid=7 action="passthrough"')
        self.w.write("FW1-utm", t.strftime("%Y-%m-%d %H"), [raw_line(t.isoformat() + "+03:00", "x", u.encode())])
        Indexer(self.cfg).process_raw()
        d = self.s.get("/api/live/now?dev=FW1").json
        self.assertEqual((d["source"], d["cpu"], d["mem"], d["sessions"], d["bps"]), ("log", 26, 37, 583659, 13763748000))
        h = self.s.get("/api/live/history?dev=FW1").json
        self.assertEqual((h["perf"][0]["cpu"], h["bytes"][0]["bytes"]), (26, 1100))
        for view, name in (("source", "ayse"), ("destination", "198.51.100.9"), ("application", "HTTPS"), ("web", "www.ornek.example")):
            r = self.s.get(f"/api/live/top?dev=FW1&view={view}&sort=bytes").json["rows"]
            self.assertEqual([(x["name"], x["bytes"]) for x in r], [(name, 1100)], view)


class Parse(unittest.TestCase):
    def test_hotspot_lines_only_from_portal(self):
        self.assertIsNone(parse_forti("FW1", datetime.now(), 'type="hotspot" event="dogrulandi" phone="905321112233"'))


class RadiusSocket(Hotspot):
    def test_retransmit_gets_same_answer(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
        s.close()
        self.cfg.hotspot |= {"bind": "127.0.0.1", "radius_port": port}
        stop = threading.Event()
        th = threading.Thread(target=hotspot.radius_server, args=(self.cfg, self.g, stop))
        th.start()
        try:
            user, pw = self.g.issue("5321112233")
            secret, auth = b"yalniz-deneme-anahtari", os.urandom(16)
            raw = pw.encode() + b"\0" * (-len(pw) % 16)
            enc, prev = b"", auth
            for i in range(0, len(raw), 16):
                prev = bytes(a ^ b for a, b in zip(raw[i:i + 16], hashlib.md5(secret + prev).digest()))
                enc += prev
            body = hotspot.attr(1, user.encode()) + hotspot.attr(2, enc)
            pkt = struct.pack("!BBH", 1, 9, 20 + len(body)) + auth + body

            def ask(src):
                c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                c.bind((src, 0))
                c.settimeout(1.5)
                try:
                    out = []
                    for _ in range(2):
                        c.sendto(pkt, ("127.0.0.1", port))
                        out.append(c.recv(4096))
                    return out
                except TimeoutError:
                    return None
                finally:
                    c.close()
            import time
            time.sleep(.3)
            self.assertIsNone(ask("127.0.0.8"))  # tanımsız istemci
            a = ask("127.0.0.2")
            self.assertEqual((a[0][0], a[0]), (2, a[1]))
        finally:
            stop.set()
            th.join()


if __name__ == "__main__":
    unittest.main()
