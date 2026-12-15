"""Ham logları sorgulanabilir Parquet dizinine çevirir, mühürler, DHCP günlüklerini toplar, uyarı üretir."""
import gzip
import logging
import shutil
import smtplib
import time
from datetime import datetime, timedelta
from pathlib import Path

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq

from . import archive, dhcp, settings
from .common import UTM, RawWriter, now, read_json, replace, setup_logging, try_unlink, write_json
from .parser import SCHEMAS, parse_line

log = logging.getLogger("indexer")
CHUNK = 100_000


def sql_list(files):
    return "[" + ",".join("'" + Path(f).as_posix().replace("'", "''") + "'" for f in files) + "]"


def live_files(index, table, day):
    """Bir günün geçerli dosyaları: gün dosyası > saat dosyası > parça dosyaları."""
    d, by, out = Path(index) / table / day, {}, []
    for p in d.glob("*.parquet") if d.exists() else ():
        stream, kind = p.stem.rsplit("_", 1)
        by.setdefault(stream, []).append((kind, p))
    for items in by.values():
        whole = [p for k, p in items if k == "d"]
        if whole:
            out += whole
            continue
        hours = {k[1:] for k, _ in items if k[0] == "h"}
        out += [p for k, p in items if k[0] == "h" or (k[0] == "p" and k[1:].split("@")[0] not in hours)]
    return out


class Indexer:
    def __init__(self, cfg, stop=None):
        self.cfg, self.stop = cfg, stop
        self.offsets_path = cfg.state / "offsets.json"
        self.offsets = read_json(self.offsets_path, {})
        self.dhcp_names = {d["name"] for d in cfg.dhcp}
        self.errors, self.drift, self.dhcp_status = {}, {}, {}
        self.started = now().isoformat()
        self.unparsed = 0
        self.alerted = set(read_json(cfg.state / "alerted.json", {}))
        self.next_stamp = self.next_mail = 0

    # ----- dizinleme -----
    def index_lines(self, index, stream, day, seg, f, dhcp, start=0):
        """f içindeki tam satırları dizinler; işlenen son konumu döndürür. Parça adı başlangıç
        konumunu taşır; çökme sonrası tekrar aynı dosyanın üzerine yazar, kayıt çiftlenmez."""
        dev, pos = stream.removesuffix(UTM), start
        while True:
            rows, n, begin, last = {}, 0, pos, None
            while n < CHUNK:
                line = f.readline()
                if not line.endswith(b"\n"):
                    break
                pos += len(line)
                n += 1
                r = parse_line(dev, dhcp, line)
                if r:
                    rows.setdefault(r[0], []).append(r[1])
                    last = r
                else:
                    self.unparsed += 1
            if last and not dhcp:
                self.drift[dev] = (last[1]["ts"] - last[2]).total_seconds()
            for table, rs in rows.items():
                self.write_part(index, table, day, f"{stream}_p{seg}@{begin:012d}", rs)
            if n < CHUNK:
                return pos

    @staticmethod
    def write_part(index, table, day, name, rows):
        schema = SCHEMAS[table]
        d = Path(index) / table / day
        d.mkdir(parents=True, exist_ok=True)
        t = pa.table({c: pa.array([r[c] for r in rows], schema.field(c).type) for c in schema.names}, schema=schema)
        tmp = d / f"{name}.tmp"
        pq.write_table(t, tmp, compression="zstd")
        replace(tmp, d / f"{name}.parquet")

    def merge(self, index, table, day, files, name):
        if not files:
            return
        d = Path(index) / table / day
        tmp, target = d / f"{name}.tmp", d / f"{name}.parquet"
        order = {"traffic": "srcip, ts", "web": "srcip, ts"}.get(table, "ts")
        con = duckdb.connect(config={"memory_limit": self.cfg.limits["index_memory"], "threads": 2,
                                     "temp_directory": str(self.cfg.state / "spill")})
        try:
            con.execute(f"COPY (SELECT * FROM read_parquet({sql_list(files)}) ORDER BY {order}) "
                        f"TO '{tmp.as_posix()}' (FORMAT parquet, COMPRESSION zstd)")
        finally:
            con.close()
        replace(tmp, target)
        for f in files:
            if f != target:
                try_unlink(f)

    def process_raw(self):
        current = (now() - timedelta(seconds=120)).strftime("%Y-%m-%d %H")
        for p in sorted(self.cfg.raw.glob("*/????-??-??/*.log")):
            if self.stop and self.stop.is_set():
                return
            stream, day = p.parts[-3], p.parts[-2]
            key = p.relative_to(self.cfg.raw).as_posix()
            if not stream.startswith("_"):
                start = self.offsets.get(key, 0)
                with open(p, "rb") as f:
                    f.seek(start)
                    end = self.index_lines(self.cfg.index, stream, day, p.stem, f, stream in self.dhcp_names, start)
                if end != start:
                    self.offsets[key] = end
                    write_json(self.offsets_path, self.offsets)
            if f"{day} {p.stem[:2]}" < current:
                for table in SCHEMAS:
                    parts = sorted((self.cfg.index / table / day).glob(f"{stream}_p{p.stem}@*.parquet"))
                    self.merge(self.cfg.index, table, day, parts, f"{stream}_h{p.stem}")
                archive.seal(self.cfg, p)
                if self.offsets.pop(key, None) is not None:
                    write_json(self.offsets_path, self.offsets)

    def close_day(self, day):
        for table in SCHEMAS:
            by = {}
            for f in live_files(self.cfg.index, table, day):
                by.setdefault(f.stem.rsplit("_", 1)[0], []).append(f)
            for stream, files in by.items():
                self.merge(self.cfg.index, table, day, files, f"{stream}_d")

    def sweep(self):
        """Panel o an okuduğu için silinememiş, birleştirilmiş parçaları temizler."""
        for table in SCHEMAS:
            for d in (self.cfg.index / table).glob("????-??-??"):
                files = list(d.glob("*.parquet"))
                if any(not f.stem.endswith("_d") for f in files):
                    live = set(live_files(self.cfg.index, table, d.name))
                    for f in files:
                        if f not in live:
                            try_unlink(f)

    # ----- DHCP -----
    def collect_dhcp(self):
        writer = RawWriter(self.cfg.raw)
        for srv in self.cfg.dhcp:
            st = self.dhcp_status.setdefault(srv["name"], {"last": None, "error": None, "paused": False})
            if not srv.get("path"):  # DC üzerindeki ajan gönderir, web süreci kabul eder
                ag = read_json(self.cfg.state / f"agent_{srv['name']}.json", {}) or {}
                st |= {"last": ag.get("last"), "paused": ag.get("paused", False), "error": ag.get("error")}
                age = (now() - datetime.fromisoformat(ag.get("seen") or self.started)).total_seconds() / 60
                if age > self.cfg.alerts["silent_minutes"]:
                    st["error"] = f"DHCP ajanından {int(age)} dakikadır haber yok" if ag.get("seen") else "DHCP ajanı henüz hiç bağlanmadı"
                continue
            try:
                dhcp.poll_share(self.cfg, writer, srv, st)
                st["error"] = None
            except OSError as e:
                st["error"] = f"DHCP günlüğü okunamadı: {e}"

    # ----- günlük işler -----
    def daily(self):
        for day in archive.build_manifests(self.cfg):
            self.close_day(day)
            archive.purge(self.cfg)
        if archive.tsa_enabled(self.cfg) and time.time() >= self.next_stamp:
            for day in archive.pending_stamps(self.cfg):
                try:
                    log.info("%s damgalandı: %s", day, archive.stamp(self.cfg, day))
                    self.errors.pop("damga", None)
                except Exception as e:
                    self.errors["damga"] = f"Zaman damgası alınamadı, 15 dakikada bir yeniden denenecek: {e}"
                    self.next_stamp = time.time() + 900
                    break

    def backup(self):
        """İsteğe bağlı: her mühürlü günün paketini başka bir konuma (NAS) kopyalar."""
        if not self.cfg.backup_dir:
            return
        done = read_json(self.cfg.state / "backup.json", [])
        waiting = set(archive.pending_stamps(self.cfg)) if archive.tsa_enabled(self.cfg) else set()
        for day in archive.manifest_days(self.cfg):
            if day not in done and day not in waiting:
                archive.export_days(self.cfg, [day], Path(self.cfg.backup_dir) / f"tunalogger-{day}.zip")
                done.append(day)
                write_json(self.cfg.state / "backup.json", done)

    def expire_temp(self):
        for d in (self.cfg.data / "imports").glob("*"):
            m = read_json(d / "import.json")
            if m and m["expires"] < now().isoformat():
                log.info("Geçici içe aktarma süresi doldu: %s", d.name)
                shutil.rmtree(d, ignore_errors=True)
        for f in (self.cfg.data / "exports").glob("*.zip"):
            if time.time() - f.stat().st_mtime > 7 * 86400:
                try_unlink(f)

    # ----- uyarılar -----
    def alerts(self):
        a, al, t = [], self.cfg.alerts, now()
        col = read_json(self.cfg.state / "collector.json") or {}

        def ago(s):
            return (t - datetime.fromisoformat(s)).total_seconds() / 60

        if not col or ago(col["time"]) > 2:
            a.append(("kritik", "toplayici", "Log toplayıcı çalışmıyor"))
        if col.get("error"):
            a.append(("kritik", "yazma", col["error"]))
        if col.get("drop_last") and ago(col["drop_last"]) < 1440:
            a.append(("kritik", "udpkayip", f"UDP tamponu taştı, servis açıldığından beri {col['drops']} log kayboldu. TLS kullanın ya da tamponu büyütün"))
        elif 0 < col.get("rcvbuf", 0) < 16 << 20:
            a.append(("uyarı", "tampon", "UDP alım tamponu küçük, ani yükte log kaybolabilir (Linux: net.core.rmem_max = 67108864)"))
        seen = read_json(self.cfg.state / "lastseen.json", {})
        for fw, s in col.get("devices", {}).items():
            e = seen.setdefault(fw, {"last": None, "traffic_last": None, "since": t.isoformat()})
            for k in ("last", "traffic_last"):
                e[k] = s[k] or e[k]
            m = ago(e["last"] or e["since"])
            if m > al["silent_minutes"]:
                a.append(("kritik", f"sessiz-{fw}", f"{fw}: " + (f"{int(m)} dakikadır log gelmiyor" if e["last"] else "hiç log gelmedi")))
            elif ago(e["traffic_last"] or e["since"]) > max(60, al["silent_minutes"]):
                a.append(("kritik", f"trafik-{fw}", f"{fw}: log geliyor ama trafik logu yok. Kurallarda 'Log Allowed Traffic: "
                          "All Sessions' açık mı?"))
        write_json(self.cfg.state / "lastseen.json", seen)
        for dev, sec in self.drift.items():
            if abs(sec) > 120:
                a.append(("uyarı", f"saat-{dev}", f"{dev}: cihaz saati sunucudan {int(sec)} sn farklı. NTP ve saat dilimini kontrol edin"))
        for ip, u in col.get("unknown", {}).items():
            if ago(u["last"]) < 60:
                a.append(("uyarı", f"kaynak-{ip}", f"Tanımsız kaynaktan gelen log reddediliyor: {ip} ({u['count']} mesaj)"))
        for name, s in self.dhcp_status.items():
            if s["error"]:
                a.append(("kritik", f"dhcp-{name}", f"{name}: {s['error']}"))
            if s["paused"]:
                a.append(("kritik", f"dhcpdur-{name}", f"{name}: Windows, DHCP günlüğünü disk/boyut sınırı nedeniyle duraklatmış"))
        if not self.cfg.dhcp:
            a.append(("uyarı", "dhcpyok", "DHCP sunucusu tanımlı değil; IP-MAC eşlemesi eksik kalır"))
        if self.cfg.hotspot["enabled"]:
            hs = read_json(self.cfg.state / "hotspot.json") or {}
            if ago(hs.get("time") or self.started) > 3:
                a.append(("kritik", "hotspot", "Hotspot portalı çalışmıyor; misafirler giriş yapamaz"))
            if hs.get("sms_error"):
                a.append(("kritik", "sms", f"Doğrulama SMS'i gönderilemiyor: {hs['sms_error']}"))
            if hs.get("missing"):
                a.append(("uyarı", "hotspotayar", "Hotspot ayarı eksik: " + ", ".join(hs["missing"])))
        du = shutil.disk_usage(self.cfg.data)
        if du.free / du.total * 100 < al["min_free_percent"]:
            a.append(("kritik", "disk", f"Disk dolmak üzere: {du.free / 2**30:.0f} GB boş"))
        if not archive.tsa_enabled(self.cfg):
            a.append(("uyarı", "damgayok", "Zaman damgası sunucusu tanımlı değil; arşiv yalnızca yerel anahtarla imzalanıyor"))
        a += [("kritik", f"hata-{k}", e) for k, e in self.errors.items()]
        return [{"level": x, "id": i, "text": m} for x, i, m in a]

    def mail(self, kind, to, *content):
        """Gönderilemezse 15 dakika bekler; hata panelde görünür."""
        from .mailer import send  # queries -> indexer döngüsünü önler
        if time.time() < self.next_mail:
            return False
        try:
            send(settings.load(self.cfg)["smtp"], to, *content)
            self.errors.pop("eposta", None)
            return True
        except (OSError, ValueError, smtplib.SMTPException) as e:
            log.error("%s e-postası gönderilemedi: %s", kind, e)
            self.errors["eposta"] = f"E-posta gönderilemedi ({kind}): {e}"
            self.next_mail = time.time() + 900
            return False

    def notify(self, alerts):
        s = settings.load(self.cfg)
        crit = {a["id"]: a["text"] for a in alerts if a["level"] == "kritik"}
        new, gone = set(crit) - self.alerted, self.alerted - set(crit)
        if not (new or gone):
            return
        if s["smtp"]["host"] and s["mail"]["alerts"] and s["mail"]["alert_to"]:
            subject = "TunaLogger: " + (f"{len(new)} yeni kritik uyarı" if new else "uyarı giderildi")
            old = read_json(self.cfg.state / "alerted.json", {})
            text = "\n".join([f"YENİ: {crit[i]}" for i in sorted(new)] + [f"GİDERİLDİ: {old.get(i, i)}" for i in sorted(gone)])
            if not self.mail("uyarı", s["mail"]["alert_to"], subject, text):
                return
        self.alerted = set(crit)
        write_json(self.cfg.state / "alerted.json", crit)

    def report(self):
        s, t = settings.load(self.cfg), now()
        day = t.date() - timedelta(days=1)
        path = self.cfg.state / "report.json"
        if not (s["smtp"]["host"] and s["mail"]["report"] and s["mail"]["report_to"]) or t.hour < s["mail"]["report_hour"] \
                or time.time() < self.next_mail or read_json(path, {}).get("day") == day.isoformat():
            return
        if self.mail("günlük rapor", s["mail"]["report_to"], *self.build_report(day)):
            write_json(path, {"day": day.isoformat()})

    def build_report(self, day):
        from .mailer import daily_report
        from .queries import Store
        store = Store(self.cfg, "spill-rapor")
        try:
            return daily_report(self.cfg, store, day, self.alerts(), shutil.disk_usage(self.cfg.data).free)
        finally:
            store.con.close()

    def status(self):
        alerts = self.alerts()
        write_json(self.cfg.state / "indexer.json", {
            "time": now().isoformat(timespec="seconds"), "alerts": alerts, "dhcp": self.dhcp_status, "unparsed": self.unparsed})
        self.notify(alerts)

    def cycle(self):
        for name, fn in (("dhcp", self.collect_dhcp), ("dizin", self.process_raw), ("mühür", self.daily), ("yedek", self.backup),
                         ("temizlik", self.sweep), ("geçici", self.expire_temp), ("durum", self.status), ("rapor", self.report)):
            try:
                fn()
                self.errors.pop(name, None)
            except Exception as e:
                log.exception("%s adımı başarısız", name)
                self.errors[name] = f"{name} adımı başarısız: {e}"


def index_import(cfg, dest, dhcp_names, progress=None):
    """Açılmış paketi kendi geçici dizinine işler; canlı dizine dokunmaz."""
    ix, files = Indexer(cfg), sorted((Path(dest) / "raw").glob("*/*/*.log.gz"))
    for n, p in enumerate(files):
        stream, day = p.parts[-3], p.parts[-2]
        if not stream.startswith("_"):
            with gzip.open(p, "rb") as f:
                ix.index_lines(Path(dest) / "index", stream, day, p.name.split(".")[0], f, stream in dhcp_names)
        if progress:
            progress((n + 1) / len(files))


def main(cfg, stop):
    setup_logging(cfg, "indexer")
    ix = Indexer(cfg, stop)
    while not stop.is_set():
        ix.cycle()
        stop.wait(20)
