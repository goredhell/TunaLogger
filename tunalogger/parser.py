"""FortiGate key=value ve Windows DHCP satırlarını tablo satırına çevirir."""
import re
from datetime import datetime, timedelta, timezone

import pyarrow as pa

from .common import HOTSPOT, TZ

KV = re.compile(r'([A-Za-z_][\w-]*)=(?:"((?:[^"\\]|\\.)*)"|(\S*))')
S, I, T, B = pa.string(), pa.int64(), pa.timestamp("us"), pa.bool_()

SCHEMAS = {
    "traffic": pa.schema([
        ("ts", T), ("start_ts", T), ("dev", S), ("vd", S), ("subtype", S), ("action", S), ("utmaction", S), ("final", B),
        ("policyid", S), ("policyname", S), ("srcip", S), ("srcport", I), ("srcmac", S), ("srcname", S), ("srcintf", S),
        ("user", S), ("grp", S), ("dstip", S), ("dstport", I), ("dstintf", S), ("dstcountry", S), ("proto", I),
        ("service", S), ("app", S), ("appcat", S), ("sent", I), ("rcvd", I), ("duration", I),
        ("natip", S), ("natport", I), ("sessionid", S)]),
    "web": pa.schema([
        ("ts", T), ("dev", S), ("subtype", S), ("level", S), ("action", S), ("srcip", S), ("user", S), ("dstip", S), ("dstport", I),
        ("hostname", S), ("url", S), ("cat", S), ("app", S), ("threat", S), ("severity", S), ("msg", S), ("sessionid", S)]),
    "event": pa.schema([
        ("ts", T), ("dev", S), ("subtype", S), ("logid", S), ("level", S), ("action", S), ("status", S), ("user", S), ("grp", S),
        ("ui", S), ("srcip", S), ("remip", S), ("tunnelip", S), ("tunneltype", S), ("tunnelid", S), ("vpntunnel", S),
        ("duration", I), ("sent", I), ("rcvd", I), ("reason", S), ("logdesc", S), ("msg", S), ("cfg", S)]),
    "dhcp": pa.schema([("ts", T), ("dev", S), ("eventid", I), ("event", S), ("ip", S), ("host", S), ("mac", S)]),
    "perf": pa.schema([("ts", T), ("dev", S), ("cpu", I), ("mem", I), ("sessions", I), ("kbps", I), ("setuprate", I)]),
    "hotspot": pa.schema([("ts", T), ("dev", S), ("event", S), ("phone", S), ("name", S), ("mac", S), ("ip", S), ("ssid", S), ("gateway", S), ("detail", S)]),
}


def num(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def clean(v):
    return None if v in (None, "", "N/A", "n/a", "(null)") else v


def mac(v):
    h = re.sub(r"[^0-9a-f]", "", (v or "").lower())
    return ":".join(h[i:i + 2] for i in range(0, 12, 2)) if len(h) == 12 and h != "0" * 12 else None


def event_time(f, received):
    """Cihazın eventtime değeri (FortiOS sürümüne göre s / ms / us / ns), yoksa date+time+tz."""
    e = num(f.get("eventtime"))
    try:
        if e:
            while e > 100_000_000_000:
                e //= 1000
            return datetime.fromtimestamp(e, TZ).replace(tzinfo=None)
        d = datetime.fromisoformat(f"{f['date']} {f['time']}")
        z = re.fullmatch(r"([+-])(\d\d):?(\d\d)", f.get("tz", ""))
        if z:
            off = timedelta(hours=int(z[2]), minutes=int(z[3])) * (1 if z[1] == "+" else -1)
            d = d.replace(tzinfo=timezone(off)).astimezone(TZ).replace(tzinfo=None)
        return d
    except (KeyError, ValueError, OSError, OverflowError):
        return received


def parse_forti(dev, received, msg):
    f = {}
    for k, q, p in KV.findall(msg):
        f[k] = q.replace('\\"', '"') if q else p
    typ = f.get("type")
    if not typ:
        return None
    g = lambda *ks: next((x for x in (clean(f.get(k)) for k in ks) if x), None)
    ts = event_time(f, received)
    base = {"ts": ts, "dev": dev, "subtype": g("subtype"), "action": g("action")}
    user = g("user", "unauthuser", "xauthuser")
    if typ == "traffic":
        dur = num(f.get("duration")) or 0
        # Uzun oturumların ara logları kümülatif değer taşır; delta varsa onu al ki trafik iki kez sayılmasın
        sent = num(f.get("sentdelta")) if "sentdelta" in f else num(f.get("sentbyte"))
        rcvd = num(f.get("rcvddelta")) if "rcvddelta" in f else num(f.get("rcvdbyte"))
        return "traffic", base | {
            "start_ts": ts - timedelta(seconds=min(dur, 10 ** 8)), "vd": g("vd"), "utmaction": g("utmaction"),
            "final": f.get("action") != "start" and not f.get("logid", "").endswith("000020"),
            "policyid": g("policyid"), "policyname": g("policyname"), "srcip": g("srcip"), "srcport": num(f.get("srcport")),
            "srcmac": mac(f.get("srcmac")), "srcname": g("srcname"), "srcintf": g("srcintf"), "user": user, "grp": g("group"),
            "dstip": g("dstip"), "dstport": num(f.get("dstport")), "dstintf": g("dstintf"), "dstcountry": g("dstcountry"),
            "proto": num(f.get("proto")), "service": g("service"), "app": g("app"), "appcat": g("appcat"),
            "sent": sent or 0, "rcvd": rcvd or 0, "duration": dur,
            "natip": g("transip"), "natport": num(f.get("transport")), "sessionid": g("sessionid")}
    if typ == "utm":
        return "web", base | {
            "level": g("level"), "srcip": g("srcip"), "user": user, "dstip": g("dstip"), "dstport": num(f.get("dstport")),
            "hostname": g("hostname", "qname"), "url": g("url"), "cat": g("catdesc", "appcat"), "app": g("app"),
            "threat": g("virus", "attack"), "severity": g("severity", "crlevel", "apprisk"), "msg": g("msg"), "sessionid": g("sessionid")}
    if typ == "hotspot" and dev == HOTSPOT:
        return "hotspot", {"ts": ts, "dev": dev, "event": g("event"), "phone": g("phone"), "name": g("name"), "mac": mac(f.get("mac")),
                           "ip": g("ip"), "ssid": g("ssid"), "gateway": g("gateway"), "detail": g("detail")}
    if typ == "event" and f.get("action") == "perf-stats":
        # bandwidth="a/b" kbit/s; hangi sayının hangi yön olduğu belgelenmediği için toplamı tutulur
        bw = [num(x) for x in f.get("bandwidth", "").split("/")]
        return "perf", {"ts": ts, "dev": dev, "cpu": num(f.get("cpu")), "mem": num(f.get("mem")), "sessions": num(f.get("totalsession")),
                        "kbps": sum(bw) if None not in bw else None, "setuprate": num(f.get("setuprate"))}
    if typ == "event" and f.get("logid", "")[-5:] in ("26001", "26002"):  # FortiGate'in kendi DHCP sunucusu
        e = 11 if f["logid"].endswith("1") else 12
        return "dhcp", {"ts": ts, "dev": dev, "eventid": e, "event": "Kira verildi / yenilendi" if e == 11 else DHCP_EVENTS[12], "ip": g("ip"),
                        "host": g("hostname"), "mac": mac(f.get("mac"))}
    if typ == "event":
        cfg = " ".join(f"{k[3:]}={f[k]}" for k in ("cfgpath", "cfgobj", "cfgattr") if clean(f.get(k)))
        return "event", base | {
            "logid": g("logid"), "level": g("level"), "status": g("status", "result"), "user": user, "grp": g("group"),
            "ui": g("ui"), "srcip": g("srcip"), "remip": g("remip"), "tunnelip": g("tunnelip", "assignip"), "tunneltype": g("tunneltype"),
            "tunnelid": g("tunnelid"), "vpntunnel": g("vpntunnel"), "duration": num(f.get("duration")), "sent": num(f.get("sentbyte")),
            "rcvd": num(f.get("rcvdbyte")), "reason": g("reason"), "logdesc": g("logdesc"), "msg": g("msg"), "cfg": cfg or None}
    return None


DHCP_EVENTS = {
    0: "Günlük başladı", 1: "Günlük durdu", 2: "Günlük duraklatıldı (disk alanı)", 10: "Yeni kira", 11: "Kira yenilendi", 12: "Kira bırakıldı",
    13: "IP çakışması", 14: "Havuz dolu", 15: "Kira reddedildi", 16: "Kira silindi", 17: "Kira süresi doldu", 18: "Kira silindi (süre doldu)"}


def parse_dhcp(dev, received, msg):
    p = msg.split(",")
    if len(p) < 7 or not p[0].isdigit():
        return None
    try:
        ts = datetime.strptime(f"{p[1]} {p[2]}", "%m/%d/%y %H:%M:%S")  # Windows bu dosyada bölgesel biçim kullanmaz
    except ValueError:
        return None
    e = int(p[0])
    return "dhcp", {"ts": ts, "dev": dev, "eventid": e, "event": DHCP_EVENTS.get(e, p[3] or None), "ip": clean(p[4]),
                    "host": clean(p[5]), "mac": mac(p[6])}


def parse_line(dev, is_dhcp, line):
    """Ham arşiv satırı -> (tablo, satır, alım zamanı) ya da None."""
    parts = line.decode("utf-8", "replace").rstrip("\n").split("\t", 2)
    if len(parts) != 3:
        return None
    try:
        received = datetime.fromisoformat(parts[0]).replace(tzinfo=None)
    except ValueError:
        return None
    r = (parse_dhcp if is_dhcp else parse_forti)(dev, received, parts[2])
    return r and (*r, received)
