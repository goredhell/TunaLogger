"""Windows DHCP denetim günlüğü: paylaşımdan okuma ve DC üzerindeki ajandan alma aynı mantığı kullanır."""
import hashlib
import re
import threading
from pathlib import Path

from .common import now, raw_line, read_json, write_json

LOCK = threading.Lock()
FILE = re.compile(r"DhcpSrvLog-[\w.-]{1,20}\.log")


def is_record(line):
    return line[:1].isdigit() and line.count(b",") >= 6


def first_id(head):
    """Windows dosyaları haftanın gününe göre adlandırır ve her hafta üzerine yazar; kimlik = ilk kayıt satırı."""
    first = next((x for x in head.splitlines() if is_record(x)), None)
    return hashlib.sha256(first).hexdigest() if first else None


def state_path(cfg, name):
    return cfg.state / f"dhcp_{name}.json"


def expected(pos, fname, ident, size=None):
    old = pos.get(fname, {})
    ok = old.get("id") == ident and (size is None or old["offset"] <= size)
    return old["offset"] if ok else 0


def store(writer, name, data, pos, fname, ident, start):
    """data: dosyanın start konumundan sonrası. Tam satırları arşive yazar, (yeni konum, duraklatıldı mı) döndürür."""
    end = data.rfind(b"\n") + 1
    paused = None
    if end:
        t = now()
        stamp, out = t.isoformat(timespec="milliseconds"), []
        for line in data[:end].splitlines():
            if is_record(line):
                out.append(raw_line(stamp, name, line.decode("cp1254", "replace").encode()))
                paused = line.split(b",")[0] == b"02"
        if out:
            writer.write(name, t.strftime("%Y-%m-%d %H"), out)
        pos[fname] = {"id": ident, "offset": start + end}
    return start + end, paused


def poll_share(cfg, writer, srv, st):
    sp = state_path(cfg, srv["name"])
    pos = read_json(sp, {})
    files = sorted(Path(srv["path"]).glob("DhcpSrvLog-*.log"), key=lambda p: p.stat().st_mtime)
    if not files:
        raise OSError("klasöre erişilemiyor ya da içinde DhcpSrvLog-*.log yok")
    for p in files:
        data = p.read_bytes()
        ident = first_id(data)
        if not ident:
            continue
        start = expected(pos, p.name, ident, len(data))
        new, paused = store(writer, srv["name"], data[start:], pos, p.name, ident, start)
        if paused is not None:
            st["paused"], st["last"] = paused, now().isoformat(timespec="seconds")
        if new != start:
            write_json(sp, pos)


def agent_seen(cfg, name, **kw):
    p = cfg.state / f"agent_{name}.json"
    write_json(p, (read_json(p, {}) or {}) | {"seen": now().isoformat(timespec="seconds")} | kw)


def agent_push(cfg, writer, name, fname, ident, offset, data):
    """Ajan gönderimi. Konum uyuşmuyorsa yazmaz, beklenen konumu bildirir: tekrar gönderim kayıt çiftlemez."""
    if not FILE.fullmatch(fname) or not re.fullmatch(r"[0-9a-f]{64}", ident) or offset < 0:
        raise ValueError("Geçersiz ajan isteği")
    with LOCK:
        agent_seen(cfg, name, error=None)
        pos = read_json(state_path(cfg, name), {})
        want = expected(pos, fname, ident)
        if offset != want:
            return {"offset": want, "accepted": False}
        new, paused = store(writer, name, data, pos, fname, ident, offset)
        if new != offset:
            write_json(state_path(cfg, name), pos)
        if paused is not None:
            agent_seen(cfg, name, paused=paused, last=now().isoformat(timespec="seconds"))
        return {"offset": new, "accepted": True}
