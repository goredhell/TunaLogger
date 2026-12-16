"""Yapılandırma, yollar ve ortak yardımcılar."""
import json
import logging
import logging.handlers
import os
import re
import time
import tomllib
from datetime import datetime, timedelta, timezone
from pathlib import Path

TZ = timezone(timedelta(hours=3))  # Türkiye 2016'dan beri sabit UTC+3
UTM = "-utm"  # UTM loglarının ayrı saklandığı akışın son eki
AUDIT = "_denetim"
HOTSPOT = "HOTSPOT"  # misafir doğrulama kayıtlarının akışı


def now():
    return datetime.now(TZ)


class Config:
    def __init__(self, path):
        with open(path, "rb") as f:
            c = tomllib.load(f)
        self.raw_config = c
        self.path = Path(path).resolve()
        self.data = Path(c["data_dir"])
        self.raw = self.data / "raw"
        self.index = self.data / "index"
        self.manifests = self.data / "manifests"
        self.state = self.data / "state"
        self.keys = self.data / "keys"
        self.collector = {"bind": "0.0.0.0", "udp_port": 514, "tcp_port": 0, "tls_port": 0} | c.get("collector", {})
        self.retention = {"access_days": 735, "utm_days": 180} | c.get("retention", {})
        self.timestamp = {"provider": "", "url": "", "username": "", "password": "", "ca_file": "", "command": []} | c.get("timestamp", {})
        self.web = {"bind": "0.0.0.0", "port": 8443} | c.get("web", {})
        self.limits = {"query_memory": "2GB", "query_threads": 4, "index_memory": "1GB"} | c.get("limits", {})
        self.alerts = {"silent_minutes": 15, "min_free_percent": 10} | c.get("alerts", {})
        self.hotspot = {"enabled": False, "bind": "0.0.0.0", "port": 8080, "cert": "", "key": "", "radius_port": 1812,
                        "sms_url": "https://otpsms.postaguvercini.com/api_json/v1/Sms/Send_1_N"} | c.get("hotspot", {})
        self.backup_dir = c.get("backup", {}).get("dir", "")
        self.firewalls = c.get("firewall", [])
        self.dhcp = c.get("dhcp", [])
        self.sources = {}
        names = [x["name"] for x in self.firewalls + self.dhcp]
        for n in names:
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", n) or n.endswith(UTM) or n.upper() == HOTSPOT:
                raise ValueError(f"Geçersiz ad: {n!r} (harf, rakam, nokta, tire kullanın)")
        if len({n.lower() for n in names}) != len(names):
            raise ValueError("Firewall ve DHCP adları birbirinden farklı olmalı")
        for fw in self.firewalls:
            for ip in fw["ips"]:
                if ip in self.sources:
                    raise ValueError(f"{ip} iki ayrı firewall için tanımlı")
                self.sources[ip] = fw["name"]
        for k, v in self.retention.items():
            if int(v) < 1:
                raise ValueError(f"retention.{k} en az 1 olmalı")
        for d in (self.raw, self.index, self.manifests, self.state, self.keys):
            d.mkdir(parents=True, exist_ok=True)

    def days_for(self, stream):
        return self.retention["utm_days" if stream.endswith(UTM) else "access_days"]


def write_json(path, obj):
    write_bytes(path, json.dumps(obj, ensure_ascii=False, indent=1).encode())


def write_bytes(path, data):
    """Atomik yazma; Windows'ta okuyan süreç varsa kısa süre yeniden dener."""
    tmp = Path(f"{path}.tmp{os.getpid()}")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    replace(tmp, path)


def replace(src, dst):
    for i in range(40):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if i == 39:
                raise
            time.sleep(0.05)


def read_json(path, default=None):
    for _ in range(20):
        try:
            return json.loads(Path(path).read_bytes())
        except FileNotFoundError:
            return default
        except (PermissionError, ValueError):
            time.sleep(0.05)
    return default


def try_unlink(path):
    try:
        os.unlink(path)
        return True
    except OSError:
        return False  # başka süreç okuyor olabilir; sonraki turda yeniden denenir


def setup_logging(cfg, name):
    d = cfg.data / "logs"
    d.mkdir(exist_ok=True)
    h = logging.handlers.RotatingFileHandler(d / f"{name}.log", maxBytes=5_000_000, backupCount=5, encoding="utf-8")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s",
                        handlers=[h, logging.StreamHandler()], force=True)


class RawWriter:
    """Ham logları raw/<akış>/<gün>/<saat>.log dosyalarına, alım zamanına göre ekler."""

    def __init__(self, root):
        self.root = Path(root)
        self.seen = set()

    def path(self, stream, hour):  # hour = "2026-12-15 14"
        d = self.root / stream / hour[:10]
        n = 0
        while True:
            p = d / (f"{hour[11:13]}.log" if n == 0 else f"{hour[11:13]}-{n}.log")
            # Saat mühürlenmişse asla üzerine yazma, yeni parça aç
            if not Path(f"{p}.gz").exists():
                return p
            n += 1

    def write(self, stream, hour, lines):
        p = self.path(stream, hour)
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "ab") as f:
            if p not in self.seen:
                self.seen = {x for x in self.seen if x.parent.name >= hour[:10]}
                self.seen.add(p)
                if f.tell():  # önceki çökmede yarım kalmış satırı kapat
                    with open(p, "rb") as r:
                        r.seek(-1, 2)
                        if r.read(1) != b"\n":
                            f.write(b"\n")
            f.write(b"".join(lines))
            f.flush()
            os.fsync(f.fileno())


def raw_line(stamp, source, msg):
    msg = msg.replace(b"\r", b" ").replace(b"\n", b" ").replace(b"\0", b"").strip()
    return stamp.encode() + b"\t" + source.encode() + b"\t" + msg + b"\n"
