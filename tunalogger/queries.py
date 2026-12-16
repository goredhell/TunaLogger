"""Parquet dizini üzerinde rapor sorguları. Kullanıcı girdisi yalnızca parametre olarak bağlanır."""
import time
from datetime import datetime, timedelta

import duckdb

from .indexer import live_files, sql_list
from .parser import SCHEMAS

GUEST = "event IN ('dogrulandi','yeniden')"

TYPES = {"string": "VARCHAR", "int64": "BIGINT", "timestamp[us]": "TIMESTAMP", "bool": "BOOLEAN"}
BLOCKED = "(coalesce(action,'') IN ('deny','blocked','dropped') OR coalesce(utmaction,'') IN ('block','blocked'))"
WHO = "coalesce(\"user\", srcname, srcip)"


class Store:
    def __init__(self, cfg, spill="spill-web"):
        self.cfg = cfg
        self.con = duckdb.connect(config={"memory_limit": cfg.limits["query_memory"], "threads": cfg.limits["query_threads"],
                                          "temp_directory": str(cfg.state / spill)})

    def source(self, roots, table, start, end):
        days, d = [], start.date()
        while d <= end.date() + timedelta(days=1):  # bölümleme alım zamanına göre; gece yarısı taşması için +1
            days.append(d.isoformat())
            d += timedelta(days=1)
        files = [f for r in roots for x in days for f in live_files(r, table, x)]
        if files:
            return f"read_parquet({sql_list(files)}, union_by_name=true)"
        cols = ",".join(f'NULL::{TYPES[str(f.type)]} AS "{f.name}"' for f in SCHEMAS[table])
        return f"(SELECT {cols} WHERE false)"

    def run(self, build, params=()):
        """build() SQL üretir. Dizinleyici tam o anda dosya birleştirirse liste yenilenip tekrar denenir."""
        for attempt in range(5):
            cur = self.con.cursor()
            try:
                cur.execute(build(), list(params))
                cols = [c[0] for c in cur.description]
                return [dict(zip(cols, r)) for r in cur.fetchall()]
            except (duckdb.IOException, duckdb.HTTPException):
                if attempt == 4:
                    raise
                time.sleep(0.2 * (attempt + 1))
            finally:
                cur.close()


class Query:
    """Tek isteğin zaman aralığı, cihaz süzgeci ve veri kaynağı."""

    def __init__(self, store, live, start, end, dev=None, imported=None):
        self.s, self.start, self.end, self.dev = store, start, end, dev
        self.roots = [imported] if imported else [live]
        self.dhcp_roots = [live] + ([imported] if imported else [])

    def src(self, table, back=0):
        return self.s.source(self.roots, table, self.start - timedelta(days=back), self.end)

    def where(self, extra=()):
        w, p = ["ts >= ?", "ts <= ?"], [self.start, self.end]
        if self.dev:
            w.append("dev = ?")
            p.append(self.dev)
        for sql, val in extra:
            w.append(sql)
            p += val if isinstance(val, list) else [val]
        return " AND ".join(w), p

    def sel(self, table, cols, extra=(), tail=""):
        w, p = self.where(extra)
        return self.s.run(lambda: f"SELECT {cols} FROM {self.src(table)} WHERE {w} {tail}", p)

    # ---- gösterge paneli ----
    def dashboard(self):
        fwd = [("coalesce(subtype,'') NOT IN ('local') AND 1=?", 1)]
        span = (self.end - self.start).total_seconds()
        step = next((s for s in (60, 300, 900, 3600, 21600, 86400) if span / s <= 120), 86400)
        kpi = self.sel("traffic", f"coalesce(sum(sent),0)::BIGINT sent, coalesce(sum(rcvd),0)::BIGINT rcvd, count(*) FILTER (final) sessions, "
                       f"count(DISTINCT srcip) ips, count(DISTINCT \"user\") users, count(*) FILTER ({BLOCKED}) blocked", fwd)[0]
        top = lambda expr, order="bytes", n=10, extra=(): self.sel(
            "traffic", f"{expr} name, sum(sent+rcvd)::BIGINT bytes, count(*) FILTER (final) sessions", [*fwd, *extra],
            f"GROUP BY 1 HAVING name IS NOT NULL ORDER BY {order} DESC LIMIT {n}")
        return {
            "kpi": kpi, "step": step,
            "series": self.sel("traffic", f"time_bucket(INTERVAL {step} SECOND, ts) t, sum(sent)::BIGINT sent, sum(rcvd)::BIGINT rcvd, "
                               f"count(*) FILTER ({BLOCKED}) blocked", fwd, "GROUP BY 1 ORDER BY 1"),
            "users": top(WHO), "apps": top("coalesce(app, service)"), "dests": top("dstip"), "countries": top("dstcountry"),
            "blocked": self.sel("traffic", "srcip || ' → ' || dstip || coalesce(':' || dstport, '') name, count(*) sessions",
                                [(f"{BLOCKED} AND 1=?", 1)], "GROUP BY 1 HAVING name IS NOT NULL ORDER BY 2 DESC LIMIT 10"),
            "devices": self.sel("traffic", "dev name, sum(sent+rcvd)::BIGINT bytes, count(*) FILTER (final) sessions", fwd, "GROUP BY 1 ORDER BY 1"),
            "threats": self.sel("web", "coalesce(threat, cat, subtype) name, count(*) sessions",
                                [("(threat IS NOT NULL OR action IN ('blocked','block','dropped','reset')) AND 1=?", 1)],
                                "GROUP BY 1 ORDER BY 2 DESC LIMIT 10"),
        }

    # ---- 5651 erişim kaydı (DHCP ile MAC eşlemeli) ----
    def leases(self):
        """MAC eşlemesinde kullanılan DHCP olayları. Ajan kopukluktan sonra eski günleri de gönderir; bölümleme alım gününe
        göre olduğu için aralığın bir hafta sonrasına da bakılır."""
        fws = ",".join(f"'{f['name']}'" for f in self.s.cfg.firewalls) or "''"  # adlar Config'te harf/rakamla sınırlı
        src = self.s.source(self.dhcp_roots, "dhcp", self.start - timedelta(days=30), self.end + timedelta(days=7))
        # g: aynı IP'nin sahibini birlikte belirleyen sunucular. Aynı saniyede birden çok olay varsa kira verme kazanır; sonuç her sorguda aynı olmalı
        return (f"SELECT * FROM (SELECT *, CASE WHEN dev IN ({fws}) THEN dev ELSE '' END g FROM {src} WHERE eventid IN (10,11,12,16,17,18) AND ip IS NOT NULL) "
                "QUALIFY row_number() OVER (PARTITION BY g, ip, ts ORDER BY eventid IN (10,11) DESC, eventid DESC, mac, dev) = 1")

    def access(self, extra=(), limit=200, offset=0, order="ts DESC", count=False, mac=None, summary=False):
        """mac verilirse yalnızca MAC'i (DHCP'ye göre, yoksa FortiGate'in gördüğü) bu olan satırlar; summary: bunların IP başına toplamı."""
        w, p = self.where(extra)
        if mac:
            w += " AND (srcmac = ? OR srcip IN (SELECT ip FROM k WHERE mac = ?))"
            p += [mac] * 3

        def build():
            base = f"SELECT * FROM {self.src('traffic')} WHERE {w}"
            if count:
                return f"SELECT count(*) n FROM ({base})"
            k = self.leases()
            page = f"ORDER BY {order} LIMIT {int(limit)} OFFSET {int(offset)}"
            out = f"SELECT * EXCLUDE (ts) FROM j ORDER BY {order}"
            if mac:  # MAC eşlemeden sonra belli olur, sayfalama da ondan sonra
                out = f"SELECT * EXCLUDE (ts) FROM j WHERE mac = ? {page}"
            if summary:
                out = ("SELECT srcip ip, dev, mac_src, min(start_ts) first_ts, max(ts) last_ts, count(*) n, sum(sent)::BIGINT sent, sum(rcvd)::BIGINT rcvd "
                       "FROM j WHERE mac = ? GROUP BY 1,2,3 ORDER BY first_ts")
            return f"""
              WITH k AS ({k}), t AS ({base} {'' if mac else page}),
              -- FortiGate'in verdiği kira yalnızca o FortiGate'in trafiğine, Windows'un verdiği hepsine uyar (şubelerde aynı alt ağ olabilir)
              d AS (SELECT dev fw, ip, ts, host, mac, eventid FROM k WHERE g <> ''
                    UNION ALL SELECT x.dev, ip, ts, host, mac, eventid FROM k, (SELECT DISTINCT dev FROM t) x WHERE g = ''),
              j AS (SELECT t.ts, t.start_ts, t.ts end_ts, t.dev, t."user", t.srcip, t.srcport,
                     coalesce(CASE WHEN d.eventid IN (10,11) THEN d.mac END, t.srcmac) mac,
                     CASE WHEN d.eventid IN (10,11) AND d.mac IS NOT NULL THEN 'DHCP' WHEN t.srcmac IS NOT NULL THEN 'FortiGate' END mac_src,
                     coalesce(CASE WHEN d.eventid IN (10,11) THEN d.host END, t.srcname) host,
                     t.dstip, t.dstport, t.proto, t.service, t.app, t.dstcountry, t.natip, t.natport, t.action, t.utmaction, t.policyid,
                     t.policyname, t.sent, t.rcvd, t.duration, t.sessionid
              FROM t ASOF LEFT JOIN d ON t.srcip = d.ip AND t.dev = d.fw AND t.start_ts >= d.ts)
              {out}"""
        return self.s.run(build, p)

    def mac_history(self, mac):
        """MAC adresine hangi dönemlerde hangi IP'ler verildi. Bir dönem, aynı IP için başka bir olay (bırakma, süre dolması,
        IP'nin başka cihaza verilmesi) gelene kadar sürer; access() ile aynı kural."""
        def build():
            k = self.leases()
            return f"""
              WITH k AS ({k}),
              o AS (SELECT *, coalesce(eventid IN (10,11) AND mac = ?, false) own FROM k WHERE (g, ip) IN (SELECT (g, ip) FROM k WHERE mac = ?)),
              l AS (SELECT *, own AND NOT coalesce(lag(own) OVER w, false) opens FROM o WINDOW w AS (PARTITION BY g, ip ORDER BY ts)),
              n AS (SELECT *, count(*) FILTER (opens) OVER (PARTITION BY g, ip ORDER BY ts) lease FROM l)
              SELECT ip, string_agg(DISTINCT dev, ', ') FILTER (own) dev, arg_max(host, ts) FILTER (own) host, min(ts) FILTER (own) first_ts,
                     max(ts) FILTER (own) last_ts, count(*) FILTER (own) records, min(ts) FILTER (NOT own) end_ts,
                     arg_min(CASE WHEN eventid IN (10,11) THEN 'IP başka cihaza verildi: ' || coalesce(mac, '?') ELSE event END, ts) FILTER (NOT own) reason
              FROM n WHERE lease > 0 GROUP BY g, ip, lease HAVING first_ts <= ? AND coalesce(end_ts, ?) >= ? ORDER BY first_ts DESC"""
        return self.s.run(build, [mac, mac, self.end, self.end, self.start])

    # ---- VPN ----
    def vpn(self, user=None):
        lo = self.start - timedelta(days=3)
        dev = "AND dev = ?" if self.dev else ""
        p = [lo, self.end] + ([self.dev] if self.dev else [])
        rows = self.s.run(lambda: f"""
          WITH e AS (SELECT * FROM {self.src('event', 3)} WHERE ts >= ? AND ts <= ? {dev} AND subtype='vpn' AND tunnelid IS NOT NULL
                     AND tunnelid <> '0' AND action IN ('tunnel-up','tunnel-down','tunnel-stats')),
          s AS (SELECT dev, tunnelid, max("user") "user", max(grp) grp, max(remip) remip, max(nullif(tunnelip,'0.0.0.0')) tunnelip,
                  max(tunneltype) tunneltype, max(vpntunnel) vpntunnel, min(ts) FILTER (action='tunnel-up') up, max(ts) FILTER (action='tunnel-down') down,
                  max(duration) duration, max(sent) sent, max(rcvd) rcvd, max(ts) seen, max(reason) FILTER (action='tunnel-down') reason FROM e GROUP BY 1,2)
          SELECT dev, coalesce("user", vpntunnel) "user", "user" IS NULL site, grp, remip, tunnelip, tunneltype,
                 coalesce(up, coalesce(down, seen) - to_seconds(coalesce(duration,0))) start_ts, down end_ts,
                 coalesce(duration, date_diff('second', up, down)) duration, sent, rcvd, seen, reason
          FROM s ORDER BY start_ts DESC""", p)
        # Aralık başlamadan biten oturumları ele; yalnızca sonradan görülenler dahil
        rows = [r for r in rows if (r["end_ts"] or self.end) >= self.start and (not user or (r["user"] or "").lower() == user.lower())]
        fails = self.sel("event", "ts, dev, \"user\", remip, action, reason, msg",
                         [("subtype='vpn' AND (action LIKE '%login-fail%' OR (status IN ('failure','failed','negotiate_error'))) AND 1=?", 1)]
                         + ([("lower(\"user\") = lower(?)", user)] if user else []), "ORDER BY ts DESC LIMIT 500")
        return {"sessions": rows, "failures": fails}

    # ---- kullanıcılar ----
    def users(self):
        return self.sel("traffic", f"{WHO} name, max(\"user\") IS NOT NULL is_user, string_agg(DISTINCT srcip, ', ') FILTER (srcip IS NOT NULL) ips, "
                        f"sum(sent)::BIGINT sent, sum(rcvd)::BIGINT rcvd, count(*) FILTER (final) sessions, count(*) FILTER ({BLOCKED}) blocked, "
                        "count(DISTINCT dstip) dests, min(ts) first_ts, max(ts) last_ts",
                        [("coalesce(subtype,'') <> 'local' AND 1=?", 1)], "GROUP BY 1 HAVING name IS NOT NULL ORDER BY sum(sent+rcvd) DESC LIMIT 500")

    def person(self, name):
        tf = [(f"lower({WHO}) = lower(?)", name)]
        ef = [("(lower(\"user\") = lower(?) OR srcip = ? OR remip = ?)", [name, name, name])]
        wf = [("(lower(\"user\") = lower(?) OR srcip = ?)", [name, name])]
        top = lambda e: self.sel("traffic", f"{e} name, sum(sent+rcvd)::BIGINT bytes, count(*) FILTER (final) sessions", tf,
                                 "GROUP BY 1 HAVING name IS NOT NULL ORDER BY 2 DESC LIMIT 10")
        return {"name": name, "apps": top("coalesce(app, service)"), "dests": top("dstip"),
                "hours": self.sel("traffic", "hour(ts) h, sum(sent+rcvd)::BIGINT bytes, count(*) FILTER (final) sessions", tf, "GROUP BY 1 ORDER BY 1"),
                "sites": self.sel("web", "hostname name, count(*) sessions, any_value(cat) cat", wf + [("hostname IS NOT NULL AND 1=?", 1)],
                                  "GROUP BY 1 ORDER BY 2 DESC LIMIT 20"),
                "events": self.sel("event", "ts, dev, subtype, action, status, remip, coalesce(msg, logdesc) msg", ef, "ORDER BY ts DESC LIMIT 100"),
                "vpn": self.vpn(name)["sessions"][:50]}

    def web(self, extra=(), limit=200, offset=0):
        return self.sel("web", "ts, dev, subtype, action, \"user\", srcip, dstip, hostname, url, cat, app, threat, severity, msg", extra,
                        f"ORDER BY ts DESC LIMIT {int(limit)} OFFSET {int(offset)}")

    def events(self, extra=(), limit=200, offset=0):
        return self.sel("event", "ts, dev, subtype, level, \"user\", ui, coalesce(remip, srcip) ip, action, status, logdesc, msg, cfg", extra,
                        f"ORDER BY ts DESC LIMIT {int(limit)} OFFSET {int(offset)}")

    # ---- hotspot ----
    def hotspot(self, extra=(), limit=200, offset=0):
        return self.sel("hotspot", "ts, event, phone, name, mac, ip, ssid, gateway, detail", extra, f"ORDER BY ts DESC LIMIT {int(limit)} OFFSET {int(offset)}")

    def hotspot_summary(self):
        return self.sel("hotspot", f"count(DISTINCT phone) FILTER ({GUEST}) guests, count(*) FILTER (event='sms') sms")[0]

    # ---- canlı panel ----
    def last_perf(self):
        r = self.sel("perf", "ts, cpu, mem, sessions, kbps", tail="ORDER BY ts DESC LIMIT 1")
        return r[0] if r else None

    def perf_history(self, step=600):
        return {"step": step,
                "perf": self.sel("perf", f"time_bucket(INTERVAL {step} SECOND, ts) t, avg(cpu)::INT cpu, avg(mem)::INT mem, avg(sessions)::BIGINT sessions, "
                                 "(avg(kbps)*1000)::BIGINT bps", tail="GROUP BY 1 ORDER BY 1"),
                "bytes": self.sel("traffic", f"time_bucket(INTERVAL {step} SECOND, ts) t, sum(sent+rcvd)::BIGINT bytes",
                                  [("coalesce(subtype,'') <> 'local' AND 1=?", 1)], "GROUP BY 1 ORDER BY 1")}

    def live_top(self, view, sort):
        """API yokken: aralıktaki loglardan ortalama. Trafik logu oturum kapanınca ya da 2 dakikalık ara kayıtla gelir."""
        sec = max(1, int((self.end - self.start).total_seconds()))
        agg = (f"sum(sent+rcvd)::BIGINT bytes, count(*) sessions, (sum(sent+rcvd)*8/{sec})::BIGINT bps, sum(sent)::BIGINT sent, sum(rcvd)::BIGINT rcvd")
        order = {"bandwidth": "bps", "bytes": "bytes", "sessions": "sessions"}[sort]
        w, p = self.where([("coalesce(subtype,'') <> 'local' AND 1=?", 1)])
        if view == "web":
            w2, p2 = self.where([("hostname IS NOT NULL AND sessionid IS NOT NULL AND 1=?", 1)])
            return self.s.run(lambda: f"""
              WITH h AS (SELECT DISTINCT dev, sessionid, hostname FROM {self.src('web')} WHERE {w2}),
              t AS (SELECT dev, sessionid, sum(sent) sent, sum(rcvd) rcvd FROM {self.src('traffic')} WHERE {w} GROUP BY 1,2)
              SELECT hostname name, NULL ip, coalesce(sum(sent+rcvd),0)::BIGINT bytes, count(*) sessions, (coalesce(sum(sent+rcvd),0)*8/{sec})::BIGINT bps,
                     coalesce(sum(sent),0)::BIGINT sent, coalesce(sum(rcvd),0)::BIGINT rcvd
              FROM h LEFT JOIN t USING (dev, sessionid) GROUP BY 1 ORDER BY {order} DESC LIMIT 50""", p2 + p)
        name, ip = {"source": (WHO, "any_value(srcip)"), "destination": ("dstip", "any_value(dstip)"), "application": ("coalesce(app, service)", "NULL"),
                    "country": ("dstcountry", "NULL")}[view]
        return self.s.run(lambda: f"SELECT {name} name, {ip} ip, {agg} FROM {self.src('traffic')} WHERE {w} GROUP BY 1 HAVING name IS NOT NULL "
                          f"ORDER BY {order} DESC LIMIT 50", p)

    def dhcp(self, extra=(), limit=200, offset=0):
        return self.sel("dhcp", "ts, dev, event, ip, host, mac", extra, f"ORDER BY ts DESC LIMIT {int(limit)} OFFSET {int(offset)}")


def lookup(store, live, when, minutes, natip=None, natport=None, dstip=None, srcip=None, imported=None):
    """Resmî talep sorgusu: 'şu gerçek IP ve portu şu anda kim kullanıyordu?'
    Trafik logu oturum KAPANIRKEN yazılır; bu yüzden zaman, oturumun başlangıç-bitiş aralığıyla karşılaştırılır."""
    tol = timedelta(minutes=minutes)
    q = Query(store, live, when - tol, when + timedelta(days=2), imported=imported)
    extra = [("start_ts <= ?", when + tol)]
    if natip:
        extra.append(("(natip = ? OR (natip IS NULL AND srcip = ?))", [natip, natip]))
    for col, v in (("coalesce(natport, srcport)", natport), ("dstip", dstip), ("srcip", srcip)):
        if v not in (None, ""):
            extra.append((f"{col} = ?", v))
    return q.access(extra, limit=1000, order="start_ts ASC")


def parse_when(s):
    d = datetime.fromisoformat(s)
    return d.replace(tzinfo=None)
