"""FortiGate REST API: yalnızca GET, yalnızca sabitlenmiş sertifikaya. Panel açıkken istek üzerine çağrılır."""
import hashlib
import http.client
import json
import ssl
import threading
import time
import urllib.parse


class ApiError(Exception):
    pass


def connect(url):
    u = urllib.parse.urlsplit(url)
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE  # FortiGate sertifikası genelde kendinden imzalı; parmak izi aşağıda denetlenir
    c = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=6, context=ctx)
    try:
        c.connect()
        return c, hashlib.sha256(c.sock.getpeercert(binary_form=True)).hexdigest()
    except OSError as e:
        c.close()
        raise ApiError(f"Bağlanılamadı: {e}") from None


def get(fg, path, **params):
    c, fp = connect(fg["url"])
    try:
        if not fg.get("fingerprint") or fp != fg["fingerprint"]:
            raise ApiError("FortiGate sertifikası onaylanan parmak iziyle uyuşmuyor; anahtar gönderilmedi")
        c.request("GET", path + "?" + urllib.parse.urlencode(params), headers={"Authorization": "Bearer " + fg["token"], "Accept": "application/json"})
        r = c.getresponse()
        body = r.read(20 << 20)
        if r.status in (401, 403):
            raise ApiError(f"FortiGate yetki vermedi ({r.status}): API anahtarını, 'trusted host' listesini ve profil yetkilerini denetleyin")
        if r.status != 200:
            raise ApiError(f"FortiGate {r.status} döndürdü: {path}")
        return json.loads(body)
    except (OSError, http.client.HTTPException, ValueError) as e:
        raise ApiError(f"FortiGate yanıtı okunamadı: {e}") from None
    finally:
        c.close()


def pick(row, *names):
    for n in names:
        v = row.get(n)
        if v not in (None, ""):
            return v
    return None


def rows_of(res):
    res = res.get("results", res) if isinstance(res, dict) else res
    if isinstance(res, dict):
        res = next((v for k in ("details", "data", "rows") if isinstance(v := res.get(k), list)), None)
    return [r for r in res or [] if isinstance(r, dict)]


NAMES = {"source": ("resolved", "srcname", "hostname", "username", "srcuser", "srcip", "srcaddr"), "destination": ("resolved", "hostname", "dstname", "dstip", "dstaddr"),
         "application": ("appname", "application", "app", "name", "service"), "country": ("country", "dstcountry", "name")}


class Live:
    def __init__(self):
        self.lock, self.cache, self.prev, self.path = threading.Lock(), {}, {}, {}

    def cached(self, key, ttl, fn):
        """Birden çok yönetici aynı anda baksa da FortiGate'e tek istek gider."""
        with self.lock:
            t, v = self.cache.get(key, (0, None))
            if time.monotonic() - t < ttl:
                if isinstance(v, ApiError):
                    raise v
                return v
        try:
            v = fn()
        except ApiError as e:
            v = e
        with self.lock:
            self.cache[key] = (time.monotonic() + (20 if isinstance(v, ApiError) else 0), v)  # ulaşılamıyorsa seyrek dene
        if isinstance(v, ApiError):
            raise v
        return v

    def status(self, name, fg):
        def work():
            res = get(fg, "/api/v2/monitor/system/resource/usage", interval="1-min", scope="global").get("results", {})

            def cur(k):
                v = res.get(k)
                v = v[0] if isinstance(v, list) and v else v
                return v.get("current") if isinstance(v, dict) else None
            out = {"cpu": cur("cpu"), "mem": cur("mem"), "sessions": cur("session"), "mbps_in": None, "mbps_out": None}
            try:
                ifs = get(fg, "/api/v2/monitor/system/interface", scope="global", include_vlan="true").get("results", {})
            except ApiError:
                return out  # arayüz yetkisi yoksa CPU/bellek yine gösterilir
            ifs = ifs if isinstance(ifs, dict) else {x.get("name"): x for x in rows_of(ifs)}
            want = fg.get("wan") or [n for n in ifs if str(n).lower().startswith("wan")]
            t = time.monotonic()
            now = {n: (ifs[n].get("rx_bytes") or 0, ifs[n].get("tx_bytes") or 0) for n in want if n in ifs}
            old_t, old = self.prev.get(name, (None, {}))
            self.prev[name] = (t, now)
            if now and old_t and set(old) == set(now) and t - old_t < 120:
                d = [sum(now[n][i] - old[n][i] for n in now) for i in (0, 1)]
                if min(d) >= 0:
                    out["mbps_in"], out["mbps_out"] = (round(x * 8 / (t - old_t) / 1e6, 2) for x in d)
            return out
        return self.cached(("status", name), 3, work)

    def top(self, name, fg, view, sort):
        def work():
            tries = [("/api/v2/monitor/fortiview/realtime-statistics", {}), ("/api/v2/monitor/fortiview/statistics", {"realtime": "true"})]
            if name in self.path:
                tries.sort(key=lambda t: t[0] != self.path[name])
            err = None
            for path, extra in tries:
                try:
                    res = get(fg, path, report_by=view, sort_by=sort, count=50, ip_version="ipv4", **extra)
                except ApiError as e:
                    err = e
                    continue
                rows = rows_of(res)
                out = []
                for r in rows:
                    tx, rx = pick(r, "tx_bandwidth") or 0, pick(r, "rx_bandwidth") or 0
                    sent, rcvd = pick(r, "sentbyte", "tx_bytes") or 0, pick(r, "rcvdbyte", "rx_bytes") or 0
                    n = pick(r, *NAMES[view])
                    out.append({"name": None if n is None else str(n), "ip": pick(r, {"source": "srcip", "destination": "dstip"}.get(view, "-")),
                                "bytes": pick(r, "bytes") or sent + rcvd, "sessions": pick(r, "sessions", "session_count", "count") or 0,
                                "bps": pick(r, "bandwidth") or tx + rx, "sent": sent or tx, "rcvd": rcvd or rx})
                if rows and not any(x["name"] for x in out):
                    err = ApiError("FortiView alan adları tanınmadı: " + ", ".join(sorted(rows[0])[:30]))
                    continue
                self.path[name] = path
                key = {"bandwidth": "bps", "bytes": "bytes", "sessions": "sessions"}[sort]
                return sorted((x for x in out if x["name"]), key=lambda x: -x[key])
            raise err
        return self.cached(("top", name, view, sort), 3, work)
