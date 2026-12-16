"""Yönetim paneli (HTTPS): raporlar, 5651 sorgusu, arşiv doğrulama, dışa/geçici içe aktarma."""
import csv
import io
import logging
import re
import secrets
import shutil
import smtplib
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

from cheroot import wsgi
from cheroot.ssl.builtin import BuiltinSSLAdapter
from flask import Flask, Response, abort, g, jsonify, request, send_file, send_from_directory, session
from werkzeug.exceptions import HTTPException

from . import __version__, archive, dhcp, fgapi, mailer, settings
from .common import AUDIT, RawWriter, now, raw_line, read_json, setup_logging, write_json
from .indexer import index_import
from .parser import mac as parse_mac
from .queries import Query, Store, lookup, parse_when
from .settings import PERMS, UserError, accounts, check_pw, set_account

log = logging.getLogger("web")
CSV_LIMIT = 1_000_000
IMPORT_DAYS = 7


# Uç nokta -> gereken yetkiler (biri yeterli). Burada olmayan her uç yalnızca super admine açıktır.
OPEN = {"me", "logout", "password"}
NEED = {"status": ("genel", "canli"), "dashboard": ("genel",), "live_now": ("canli",), "live_history": ("canli",), "live_top": ("canli",),
        "users": ("kullanicilar",), "person": ("kullanicilar",), "vpn": ("vpn",), "api_lookup": ("sorgu",), "mac_history": ("sorgu",), "mac_traffic": ("sorgu",), "to_csv": ("csv",),
        "arch": ("arsiv", "disa", "ice"), "verify": ("arsiv",), "export": ("disa",), "download": ("disa",), "del_export": ("disa",),
        "upload": ("ice",), "do_import": ("ice",), "del_import": ("ice",), "listing": ()}
KIND = {"traffic": "trafik", "web": "web", "event": "olaylar", "dhcp": "dhcp", "hotspot": "hotspot", "vpn": "vpn", "users": "kullanicilar", "lookup": "sorgu",
        "mac": "sorgu", "mac-trafik": "sorgu"}


# ---------- arka plan işleri ----------
class Jobs:
    def __init__(self):
        self.items, self.lock = {}, threading.Lock()

    def start(self, kind, title, fn):
        jid = secrets.token_hex(8)
        j = {"id": jid, "kind": kind, "title": title, "progress": 0, "state": "çalışıyor", "error": None, "result": None,
             "time": now().isoformat(timespec="seconds")}

        def work():
            with self.lock:  # ağır işler sırayla
                try:
                    j["result"] = fn(lambda x: j.update(progress=round(x, 3)))
                    j.update(state="bitti", progress=1)
                except Exception as e:
                    log.exception("%s başarısız", title)
                    j.update(state="hata", error=str(e))
        self.items[jid] = j
        for k in list(self.items)[:-30]:
            if self.items[k]["state"] != "çalışıyor":
                self.items.pop(k)
        threading.Thread(target=work, daemon=True).start()
        return jid


def create_app(cfg):
    app = Flask(__name__, static_folder=None)
    app.secret_key = (cfg.keys / "session.key").read_bytes()
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=True, SESSION_COOKIE_SAMESITE="Strict",
                      SESSION_COOKIE_NAME="tunalogger", PERMANENT_SESSION_LIFETIME=timedelta(hours=8), MAX_CONTENT_LENGTH=1 << 20)
    app.json.sort_keys = False
    app.json.ensure_ascii = False
    store, jobs, fails, live = Store(cfg), Jobs(), {}, fgapi.Live()
    audit_writer, audit_lock = RawWriter(cfg.raw), threading.Lock()
    agent_writer = RawWriter(cfg.raw)
    exports, imports = cfg.data / "exports", cfg.data / "imports"
    exports.mkdir(exist_ok=True)
    imports.mkdir(exist_ok=True)
    static = Path(__file__).parent / "static"

    def audit(action, detail="", user=None):
        """Kim neyi sorguladı / indirdi: bu kayıtlar da imzalı arşive girer."""
        t = now()
        detail = re.sub(r"[\r\n\t]", " ", str(detail))[:2000]
        line = raw_line(t.isoformat(timespec="milliseconds"), request.remote_addr or "-",
                        f"user={user or session.get('u') or '-'} action={action} detail={detail}".encode())
        with audit_lock:
            audit_writer.write(AUDIT, t.strftime("%Y-%m-%d %H"), [line])

    @app.before_request
    def guard():
        if request.method == "POST" and (request.content_length or 0) <= app.config["MAX_CONTENT_LENGTH"]:
            request.get_data()  # gövde okunmadan reddedilen istekte bağlantı sıfırlanır, hata mesajı görünmez
        if request.path == "/ingest/dhcp":
            return None  # DC ajanı: oturum yerine kendi anahtarıyla doğrulanır
        if request.method == "POST" and request.headers.get("X-TunaLogger") != "1":
            return jsonify(error="Geçersiz istek"), 403
        if not request.path.startswith("/api/") or request.path == "/api/login":
            return None
        a = accounts(cfg).get(session.get("u"))
        if not a or not a.get("enabled", True) or a.get("epoch") != session.get("e"):
            return jsonify(error="Oturum gerekli"), 401
        g.super = a["role"] == "super"
        g.perms = set(PERMS) if g.super else set(a.get("perms", []))
        need = NEED.get(request.endpoint)
        if g.super or request.endpoint in OPEN:
            return None
        if need is None or (need and not g.perms & set(need)):
            return jsonify(error="Bu bölüm için yetkiniz yok. Super admin hesabınıza yetki verebilir."), 403
        if request.args.get("src") and "ice" not in g.perms:
            return jsonify(error="İçe aktarılan paketler için yetkiniz yok"), 403
        return None

    def require(perm):
        if perm not in g.perms:
            abort(403, "Bu bölüm için yetkiniz yok. Super admin hesabınıza yetki verebilir.")

    @app.after_request
    def headers(r):
        r.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
                          "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'"})
        if request.path.startswith("/api/"):
            r.headers["Cache-Control"] = "no-store"
        return r

    @app.errorhandler(Exception)
    def on_error(e):
        if isinstance(e, HTTPException):
            return jsonify(error=e.description), e.code
        if isinstance(e, (UserError, ValueError, fgapi.ApiError)):
            return jsonify(error=str(e)), 400
        log.exception("istek hatası")
        return jsonify(error="Sunucu hatası. Ayrıntı logs/web.log dosyasında."), 500

    @app.get("/")
    def home():
        return send_from_directory(static, "index.html")

    @app.get("/static/<path:p>")
    def assets(p):
        return send_from_directory(static, p)

    # ----- oturum -----
    @app.post("/api/login")
    def login():
        b, ip = request.get_json(), request.remote_addr
        t = time.time()
        fails[ip] = [x for x in fails.get(ip, []) if t - x < 600]
        if len(fails[ip]) >= 8:
            return jsonify(error="Çok fazla hatalı deneme. 10 dakika sonra yeniden deneyin."), 429
        name, pw = str(b.get("user", "")), str(b.get("password", ""))
        a = accounts(cfg).get(name)
        ok = check_pw(pw, a["hash"] if a else "00" * 16 + ":" + "00" * 64)
        if not (a and ok and a.get("enabled", True)):
            fails[ip].append(t)
            audit("giris-hatali", name[:64], user="-")
            return jsonify(error="Kullanıcı adı ya da parola hatalı"), 401
        fails.pop(ip, None)
        session.clear()
        session.permanent = True
        session["u"], session["e"] = name, a.get("epoch")
        audit("giris")
        return jsonify(user=name)

    @app.post("/api/logout")
    def logout():
        audit("cikis")
        session.clear()
        return jsonify(ok=True)

    @app.get("/api/me")
    def me():
        return jsonify(user=session["u"], super=g.super, perms=[p for p in PERMS if p in g.perms], version=__version__,
                       devices=[f["name"] for f in cfg.firewalls], imports=list_imports() if "ice" in g.perms else [])

    @app.post("/api/password")
    def password():
        b = request.get_json()
        if not check_pw(str(b.get("old", "")), accounts(cfg)[session["u"]]["hash"]):
            raise UserError("Mevcut parola hatalı")
        set_account(cfg, session["u"], str(b.get("new", "")))
        audit("parola-degisti")
        session.clear()
        return jsonify(ok=True)

    # ----- raporlar -----
    def list_imports():
        out = []
        for d in sorted(imports.glob("*")):
            if m := read_json(d / "import.json"):
                out.append(m)
        return out

    def import_root(iid):
        if not iid:
            return None
        if not re.fullmatch(r"[0-9a-f]{16}", iid) or not (imports / iid / "import.json").exists():
            raise UserError("İçe aktarılan paket bulunamadı (süresi dolmuş olabilir)")
        return imports / iid / "index"

    def query():
        a = request.args
        end = parse_when(a["to"]) if a.get("to") else now().replace(tzinfo=None)
        start = parse_when(a["from"]) if a.get("from") else end - timedelta(hours=24)
        if not timedelta(0) < end - start <= timedelta(days=740):
            raise UserError("Geçersiz tarih aralığı")
        return Query(store, cfg.index, start, end, a.get("dev") or None, import_root(a.get("src")))

    def ip_filter(col, v):
        return (f"starts_with({col}, ?)", v) if v.endswith((".", ":")) else (f"{col} = ?", v)

    def filters(kind):
        a, f = request.args, []
        text = lambda *cols: "(" + " OR ".join(f"contains(lower(coalesce({c},'')), lower(?))" for c in cols) + ")"
        if a.get("user"):
            f.append((text('"user"'), a["user"]))
        if a.get("srcip"):
            f.append(ip_filter({"event": "coalesce(srcip, remip)", "dhcp": "ip"}.get(kind, "srcip"), a["srcip"]))
        if kind in ("traffic", "web") and a.get("dstip"):
            f.append(ip_filter("dstip", a["dstip"]))
        if kind == "traffic":
            if a.get("dstport"):
                f.append(("dstport = ?", int(a["dstport"])))
            if a.get("natip"):
                f.append(("natip = ?", a["natip"]))
            if a.get("natport"):
                f.append(("natport = ?", int(a["natport"])))
        if a.get("blocked"):
            f.append(("(action IN ('deny','blocked','dropped','block')" + (" OR utmaction IN ('block','blocked')" if kind == "traffic" else "")
                      + ") AND 1=?", 1))
        if a.get("subtype") and kind in ("web", "event"):
            f.append(("subtype = ?", a["subtype"]))
        if a.get("q"):
            cols = {"traffic": ("app", "service", "policyname", "dstcountry", "srcname"), "web": ("hostname", "url", "cat", "threat", "msg", "app"),
                    "event": ("msg", "logdesc", "action", "cfg"), "dhcp": ("host", "mac", "event"),
                    "hotspot": ("phone", "name", "mac", "ssid", "event")}[kind]
            f.append((text(*cols), [a["q"]] * len(cols)))
        return f

    def page():
        return {"limit": 200, "offset": max(0, int(request.args.get("offset", 0)))}

    @app.get("/api/status")
    def status():
        ix = read_json(cfg.state / "indexer.json", {}) or {}
        alerts = ix.get("alerts", [])
        if not ix or now() - datetime.fromisoformat(ix["time"]) > timedelta(minutes=15):
            alerts = [{"level": "kritik", "id": "dizin", "text": "Dizinleyici çalışmıyor; mühürleme ve uyarılar durmuş olabilir"}, *alerts]
        du = shutil.disk_usage(cfg.data)
        return jsonify(alerts=alerts, collector=read_json(cfg.state / "collector.json"), dhcp=ix.get("dhcp", {}), unparsed=ix.get("unparsed", 0),
                       disk={"total": du.total, "free": du.free}, retention=cfg.retention)

    @app.get("/api/dashboard")
    def dashboard():
        return jsonify(query().dashboard())

    @app.get("/api/users")
    def users():
        return jsonify(rows=query().users())

    @app.get("/api/person")
    def person():
        audit("kullanici-raporu", request.query_string.decode())
        d = query().person(request.args["name"])
        for key, perm in (("sites", "web"), ("events", "olaylar"), ("vpn", "vpn")):
            if perm not in g.perms:
                d[key] = None
        return jsonify(d)

    @app.get("/api/vpn")
    def vpn():
        return jsonify(query().vpn())

    LISTS = {"traffic": lambda q, f, **k: q.access(f, **k), "web": lambda q, f, **k: q.web(f, **k),
             "event": lambda q, f, **k: q.events(f, **k), "dhcp": lambda q, f, **k: q.dhcp(f, **k),
             "hotspot": lambda q, f, **k: q.hotspot(f, **k)}

    @app.get("/api/list/<kind>")
    def listing(kind):
        if kind not in LISTS:
            raise UserError("Bilinmeyen rapor")
        require(KIND[kind])
        audit("arama-" + kind, request.query_string.decode())
        return jsonify(rows=LISTS[kind](query(), filters(kind), **page()))

    def do_lookup():
        a = request.args
        if not a.get("when") or not (a.get("natip") or a.get("srcip") or a.get("dstip")):
            raise UserError("Tarih-saat ve en az bir IP adresi girin")
        num = lambda k: int(a[k]) if a.get(k) else None
        return lookup(store, cfg.index, parse_when(a["when"]), min(1440, num("tol") or 2), a.get("natip"), num("natport"),
                      a.get("dstip"), a.get("srcip"), import_root(a.get("src")))

    @app.get("/api/lookup")
    def api_lookup():
        audit("5651-sorgu", request.query_string.decode())
        return jsonify(rows=do_lookup())

    def mac_arg():
        m = parse_mac(request.args.get("mac"))
        if not m:
            raise UserError("MAC adresini 12 haneli yazın, ör. 00:15:5D:01:02:03")
        return m

    @app.get("/api/mac/history")
    def mac_history():
        m = mac_arg()
        audit("5651-mac-sorgu", request.query_string.decode())
        return jsonify(mac=m, rows=query().mac_history(m))

    @app.get("/api/mac/traffic")
    def mac_traffic():
        m, q, pg = mac_arg(), query(), page()
        audit("5651-mac-trafik", request.query_string.decode())
        return jsonify(ips=None if pg["offset"] else q.access(mac=m, summary=True), rows=q.access(mac=m, **pg))

    @app.get("/api/csv/<kind>")
    def to_csv(kind):
        if kind not in KIND:
            raise UserError("Bilinmeyen rapor")
        require(KIND[kind])
        audit("csv-" + kind, request.query_string.decode())
        if kind == "lookup":
            rows = do_lookup()
        elif kind == "mac":
            rows = query().mac_history(mac_arg())
        elif kind == "mac-trafik":
            rows = query().access(mac=mac_arg(), limit=CSV_LIMIT + 1)
        elif kind == "vpn":
            rows = query().vpn()["sessions"]
        elif kind == "users":
            rows = query().users()
        else:
            rows = LISTS[kind](query(), filters(kind), limit=CSV_LIMIT + 1)
        if len(rows) > CSV_LIMIT:
            raise UserError(f"Sonuç {CSV_LIMIT:,} satırı aşıyor. Eksik dosya üretmemek için durduruldu; aralığı daraltın.")

        def cell(v):
            s = "" if v is None else str(v)
            return "'" + s if s.startswith(("=", "+", "-", "@", "\t", "\r")) and not isinstance(v, (int, float)) else s  # Excel formül enjeksiyonu

        def gen():
            buf = io.StringIO()
            w = csv.writer(buf, delimiter=";")
            buf.write("﻿")
            if rows:
                w.writerow(rows[0].keys())
            for i, r in enumerate(rows):
                w.writerow([cell(v) for v in r.values()])
                if i % 2000 == 1999:
                    yield buf.getvalue()
                    buf.seek(0)
                    buf.truncate()
            yield buf.getvalue()
        return Response(gen(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename=tunalogger-{kind}.csv"})

    # ----- arşiv -----
    @app.get("/api/archive")
    def arch():
        days = []
        for d in reversed(archive.manifest_days(cfg)):
            m = read_json(cfg.manifests / f"{d}.json")
            by = {}
            for s in m["segments"]:
                st = by.setdefault(s["path"].split("/")[0], {"bytes": 0, "lines": 0, "gone": False})
                st["bytes"] += s["bytes"]
                st["lines"] += s["lines"] or 0
            for k, st in by.items():
                st["gone"] = not (cfg.raw / k / d).exists()
            days.append({"day": d, "stamped": (cfg.manifests / f"{d}.json.tsr").exists(), "problems": len(m["problems"]), "streams": by})
        ice, disa = "ice" in g.perms, "disa" in g.perms
        return jsonify(days=days, jobs=list(jobs.items.values())[::-1], imports=list_imports() if ice else [],
                       exports=[{"name": f.name, "bytes": f.stat().st_size} for f in sorted(exports.glob("*.zip"))] if disa else [],
                       incoming=[{"name": f.name, "bytes": f.stat().st_size} for f in sorted(imports.glob("*.zip"))] if ice else [],
                       incoming_dir=str(imports), tsa=archive.tsa_enabled(cfg))

    def body_days():
        days = request.get_json().get("days") or []
        if not days or not all(isinstance(d, str) and re.fullmatch(r"\d{4}-\d\d-\d\d", d) for d in days):
            raise UserError("En az bir gün seçin")
        return sorted(set(days))

    @app.post("/api/admin/verify")
    def verify():
        days = body_days()
        audit("dogrulama", ",".join(days))

        def work(prog):
            out = []
            for i, d in enumerate(days):
                out.append(archive.verify_day(cfg, d))
                prog((i + 1) / len(days))
            return out
        return jsonify(job=jobs.start("doğrulama", f"{len(days)} gün doğrulanıyor", work))

    @app.post("/api/admin/export")
    def export():
        days, streams = body_days(), request.get_json().get("streams") or None
        audit("disa-aktarma", f"{','.join(days)} {streams or 'tumu'}")
        rng = days[0] if len(days) == 1 else f"{days[0]}_{days[-1]}_{len(days)}gun"
        name = f"tunalogger-{rng}-{now():%H%M%S}.zip"

        def work(prog):
            return {"file": name} | archive.export_days(cfg, days, exports / name, streams, prog)
        return jsonify(job=jobs.start("dışa aktarma", f"{len(days)} gün: {name}", work))

    def zip_name(folder, n):
        if not re.fullmatch(r"[\w.-]+\.zip", n) or not (folder / n).is_file():
            raise UserError("Dosya bulunamadı")
        return folder / n

    @app.get("/api/admin/export/<name>")
    def download(name):
        audit("paket-indirme", name)
        return send_file(zip_name(exports, name).resolve(), as_attachment=True)

    @app.post("/api/admin/export/<name>/delete")
    def del_export(name):
        zip_name(exports, name).unlink()
        audit("paket-silme", name)
        return jsonify(ok=True)

    @app.post("/api/admin/upload")
    def upload():
        """Büyük dosya: gövde belleğe alınmadan doğrudan diske akıtılır."""
        request.max_content_length = 1 << 40  # None, genel 1 MB sınırına geri döner
        name = re.sub(r"[^\w.-]", "_", request.args.get("name", "paket.zip"))[-100:]
        if not name.endswith(".zip"):
            raise UserError("Yalnızca .zip paketleri yüklenebilir")
        size = request.content_length or 0
        if size > shutil.disk_usage(imports).free * 0.5:
            raise UserError("Diskte yeterli boş alan yok")
        part = imports / f"{name}.{secrets.token_hex(4)}.part"
        try:
            with open(part, "wb") as f:
                shutil.copyfileobj(request.stream, f, 1 << 20)
            if part.stat().st_size != size:
                raise UserError("Yükleme yarım kaldı")
            part.replace(imports / name)
        finally:
            part.unlink(missing_ok=True)
        audit("paket-yukleme", name)
        return jsonify(name=name)

    @app.post("/api/admin/import")
    def do_import():
        b = request.get_json()
        src = zip_name(imports, str(b.get("name", "")))
        keep = max(1, min(90, int(b.get("keep_days") or IMPORT_DAYS)))
        audit("ice-aktarma", src.name)

        def work(prog):
            iid = secrets.token_hex(8)
            dest = imports / iid
            dest.mkdir()
            try:
                meta, results = archive.unpack(cfg, src, dest)
                prog(0.1)
                index_import(cfg, dest, set(meta["dhcp"]), lambda x: prog(0.1 + 0.9 * x))
                shutil.rmtree(dest / "raw", ignore_errors=True)
                (dest / "index").mkdir(exist_ok=True)
                info = {"id": iid, "name": src.name, "days": meta["days"], "expires": (now() + timedelta(days=keep)).isoformat(timespec="seconds"),
                        "errors": sum(len(r["errors"]) for r in results), "checks": results}
                write_json(dest / "import.json", info)
                src.unlink(missing_ok=True)  # kullanıcıda özgün paket var; sunucuda ikinci kopya tutulmaz
                return info
            except BaseException:
                shutil.rmtree(dest, ignore_errors=True)
                raise
        return jsonify(job=jobs.start("içe aktarma", src.name, work))

    @app.post("/api/admin/import/<iid>/delete")
    def del_import(iid):
        import_root(iid)
        for _ in range(10):
            shutil.rmtree(imports / iid, ignore_errors=True)
            if not (imports / iid).exists():
                break
            time.sleep(0.3)
        audit("ice-aktarma-silme", iid)
        return jsonify(ok=True)

    # ----- canlı panel -----
    def device():
        dev = request.args.get("dev", "")
        if dev not in {f["name"] for f in cfg.firewalls}:
            raise UserError("Firewall seçin")
        fg = settings.load(cfg)["fortigates"].get(dev)
        return dev, fg if fg and fg.get("token") and fg.get("fingerprint") else None

    def recent(dev, minutes):
        t = now().replace(tzinfo=None)
        return Query(store, cfg.index, t - timedelta(minutes=minutes), t, dev)

    @app.get("/api/live/now")
    def live_now():
        """API tanımlıysa anlık değer, yoksa son perf-stats logu. Kaynak ekranda belirtilir."""
        dev, fg = device()
        err = None
        if fg:
            try:
                d = live.status(dev, fg)
                both = (d["mbps_in"], d["mbps_out"])
                return jsonify(source="api", ts=now().isoformat(timespec="seconds"), cpu=d["cpu"], mem=d["mem"], sessions=d["sessions"],
                               bps=None if None in both else round(sum(both) * 1e6), error=None)
            except fgapi.ApiError as e:
                err = str(e)
        p = recent(dev, 30).last_perf() or {}
        return jsonify(source="log", ts=p["ts"].isoformat() if p else None, cpu=p.get("cpu"), mem=p.get("mem"), sessions=p.get("sessions"),
                       bps=p["kbps"] * 1000 if p.get("kbps") is not None else None, error=err)

    @app.get("/api/live/history")
    def live_history():
        return jsonify(recent(device()[0], 1440).perf_history())

    @app.get("/api/live/top")
    def live_top():
        dev, fg = device()
        view, sort = request.args.get("view", "application"), request.args.get("sort", "bandwidth")
        if view not in ("application", "web", "source", "destination", "country") or sort not in ("bandwidth", "bytes", "sessions"):
            raise UserError("Geçersiz görünüm")
        if view == "web":
            require("web")
        err = None
        if fg and view != "web":  # FortiGate site bazında anlık liste vermiyor; siteler loglardan
            try:
                return jsonify(source="api", rows=live.top(dev, fg, view, sort), error=None)
            except fgapi.ApiError as e:
                err = str(e)
        return jsonify(source="log", minutes=10, rows=recent(dev, 10).live_top(view, sort), error=err)

    # ----- DC ajanı -----
    @app.post("/ingest/dhcp")
    def ingest():
        a, auth = request.args, request.headers.get("Authorization", "")
        name = a.get("name", "")
        if not auth.startswith("Bearer ") or not settings.check_agent(cfg, name, auth[7:]):
            log.warning("DHCP ajanı reddedildi: %s, %s", request.remote_addr, name[:64])
            return jsonify(error="Anahtar geçersiz"), 401
        if a.get("error"):
            dhcp.agent_seen(cfg, name, error=re.sub(r"\s+", " ", a["error"])[:300])
            return jsonify(ok=True)
        return jsonify(dhcp.agent_push(cfg, agent_writer, name, a.get("file", ""), a.get("id", ""), int(a.get("offset", -1)), request.get_data()))

    # ----- ayarlar (yalnızca super admin: NEED içinde yoklar) -----
    @app.get("/api/settings")
    def get_settings():
        return jsonify(settings=settings.public(settings.load(cfg)), perms=PERMS, firewalls=[f["name"] for f in cfg.firewalls], hotspot=cfg.hotspot["enabled"],
                       agents=[{"name": d["name"], "seen": (read_json(cfg.state / f"agent_{d['name']}.json", {}) or {}).get("seen")}
                               for d in cfg.dhcp if not d.get("path")],
                       accounts=[{"name": k, "super": v["role"] == "super", "perms": v.get("perms", []), "enabled": v.get("enabled", True)}
                                 for k, v in accounts(cfg).items()])

    @app.post("/api/settings/account")
    def save_account():
        b = request.get_json()
        name = str(b.get("name", "")).strip()
        set_account(cfg, name, str(b["password"]) if b.get("password") else None, b.get("perms"), b.get("enabled"), bool(b.get("delete")))
        audit("hesap", f"{name} " + ("silindi" if b.get("delete") else f"yetkiler={b.get('perms')} acik={b.get('enabled')} parola={'degisti' if b.get('password') else 'ayni'}"))
        return jsonify(ok=True)

    @app.post("/api/settings/agent")
    def agent_token():
        name = str(request.get_json().get("name", ""))
        tok = settings.new_agent_token(cfg, name)
        audit("dhcp-ajan-anahtari", name)
        return jsonify(token=tok)

    @app.post("/api/settings/fortigate")
    def fortigate():
        b = request.get_json()
        name = str(b.get("name", ""))
        settings.set_fortigate(cfg, name, b.get("url"), b.get("token"), None, b.get("wan"), bool(b.get("delete")))
        audit("fortigate-api", name)
        return jsonify(ok=True)

    @app.post("/api/settings/fortigate/probe")
    def probe():
        """1. adım: sertifika parmak izini göster (anahtar gönderilmez). 2. adım: onaylanan parmak iziyle bağlan ve dene."""
        b = request.get_json()
        name = str(b.get("name", ""))
        fg = settings.load(cfg)["fortigates"].get(name)
        if not fg or not fg["url"]:
            raise UserError("Önce adresi kaydedin")
        if b.get("fingerprint"):
            if not re.fullmatch(r"[0-9a-f]{64}", b["fingerprint"]):
                raise UserError("Geçersiz parmak izi")
            settings.set_fortigate(cfg, name, fingerprint=b["fingerprint"])
            audit("fortigate-sertifika", f"{name} {b['fingerprint']}")
            fg = settings.load(cfg)["fortigates"][name]
            if not fg["token"]:
                raise UserError("Sertifika kaydedildi. API anahtarını da girin.")
            tester = fgapi.Live()
            s = tester.status(name, fg)
            try:
                n = len(tester.top(name, fg, "source", "bandwidth"))
                return jsonify(result=f"CPU %{s['cpu']}, bellek %{s['mem']}, {s['sessions']} oturum, FortiView {n} satır")
            except fgapi.ApiError as e:
                return jsonify(result=f"CPU %{s['cpu']}, bellek %{s['mem']}. FortiView alınamadı, liste loglardan üretilecek: {e}")
        c, fp = fgapi.connect(fg["url"])
        c.close()
        return jsonify(fingerprint=fp, known=fp == fg["fingerprint"])

    @app.post("/api/settings/test-mail")
    def test_mail():
        to = settings._mails([str(request.get_json().get("to", ""))])
        audit("deneme-eposta", to)
        try:
            mailer.send(settings.load(cfg)["smtp"], to, "TunaLogger deneme e-postası", "SMTP ayarları çalışıyor.")
        except (OSError, smtplib.SMTPException) as e:
            raise UserError(f"Gönderilemedi: {e}") from None
        return jsonify(ok=True)

    @app.post("/api/settings/test-report")
    def test_report():
        day = now().date() - timedelta(days=1)
        ix = read_json(cfg.state / "indexer.json", {}) or {}
        subject, text, html = mailer.daily_report(cfg, store, day, ix.get("alerts", []), shutil.disk_usage(cfg.data).free)
        return jsonify(subject=subject, text=text)

    @app.post("/api/settings/test-sms")
    def test_sms():
        from .hotspot import phone_of, send_sms
        phone, s = phone_of(str(request.get_json().get("phone", ""))), settings.load(cfg)
        if not phone:
            raise UserError("Geçerli bir Türkiye cep telefonu numarası girin")
        audit("deneme-sms", phone)
        try:
            send_sms(cfg, s["sms"], phone, s["sms"]["text"].replace("{firma}", s["hotspot"]["company"]).replace("{kod}", "000000").strip())
        except RuntimeError as e:
            raise UserError(str(e)) from None
        return jsonify(ok=True)

    @app.post("/api/settings/<section>")
    def save_settings(section):
        b = request.get_json()
        settings.update(cfg, section, b)
        audit("ayar", f"{section}: {', '.join(b)}")
        return jsonify(ok=True)

    return app


def main(cfg, stop):
    setup_logging(cfg, "web")
    w = cfg.web
    srv = wsgi.Server((w["bind"], w["port"]), create_app(cfg), numthreads=12, server_name="tunalogger")
    srv.ssl_adapter = BuiltinSSLAdapter(str(cfg.keys / "server.crt"), str(cfg.keys / "server.key"))
    threading.Thread(target=lambda: (stop.wait(), srv.stop()), daemon=True).start()
    log.info("Panel: https://%s:%s", w["bind"], w["port"])
    srv.start()
