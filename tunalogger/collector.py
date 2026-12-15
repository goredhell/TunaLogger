"""Syslog alıcısı (UDP / TCP / TLS). Yalnızca alır ve ham halde diske yazar."""
import logging
import socket
import ssl
import threading
import time

from .common import UTM, RawWriter, now, raw_line, setup_logging, write_json

log = logging.getLogger("collector")
MAX_MSG = 65535


class Collector:
    def __init__(self, cfg, stop):
        self.cfg, self.stop = cfg, stop
        self.buf, self.lock = [], threading.Lock()
        self.stats = {fw["name"]: {"count": 0, "last": None, "traffic_last": None} for fw in cfg.firewalls}
        self.unknown = {}
        self.conns = threading.BoundedSemaphore(64)
        self.error = None
        self.rcvbuf = 0
        self.drops, self.drop_last = 0, None

    def known(self, ip):
        if ip in self.cfg.sources:
            return True
        with self.lock:
            if ip in self.unknown or len(self.unknown) < 100:
                u = self.unknown.setdefault(ip, {"count": 0})
                u["count"] += 1
                u["last"] = now().isoformat(timespec="seconds")
        return False

    def add(self, ip, msg):
        with self.lock:
            self.buf.append((time.time(), ip, msg))

    def udp(self, sock):
        while not self.stop.is_set():
            try:
                msg, addr = sock.recvfrom(MAX_MSG)
            except socket.timeout:
                continue
            except ConnectionResetError:  # Windows: önceki ICMP hatası
                continue
            if self.known(addr[0]):
                self.add(addr[0], msg)

    def accept(self, sock, ctx):
        while not self.stop.is_set():
            try:
                c, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError as e:
                log.warning("accept: %s", e)
                continue
            if not self.known(addr[0]) or not self.conns.acquire(blocking=False):
                c.close()
                continue
            threading.Thread(target=self.stream, args=(c, addr[0], ctx), daemon=True).start()

    def stream(self, c, ip, ctx):
        try:
            c.settimeout(15)
            c.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            if ctx:
                c = ctx.wrap_socket(c, server_side=True)
            log.info("%s bağlandı (%s)", ip, "TLS" if ctx else "TCP")
            c.settimeout(1)
            data = b""
            while not self.stop.is_set():
                try:
                    chunk = c.recv(262144)
                except (socket.timeout, ssl.SSLWantReadError):
                    continue
                if not chunk:
                    break
                msgs, data = split_frames(data + chunk)
                for m in msgs:
                    self.add(ip, m)
            if data.strip():
                self.add(ip, data)
        except (OSError, ValueError) as e:
            log.warning("%s bağlantısı kapandı: %s", ip, e)
        finally:
            c.close()
            self.conns.release()

    def flush(self, writer):
        with self.lock:
            batch, self.buf = self.buf, []
        groups, cache = {}, {}
        for t, ip, msg in batch:
            sec = int(t)
            if sec not in cache:
                d = now().fromtimestamp(sec, now().tzinfo)
                cache[sec] = (d.strftime("%Y-%m-%d %H"), d.strftime("%Y-%m-%dT%H:%M:%S"))
            hour, stamp = cache[sec]
            name = self.cfg.sources[ip]
            full = f"{stamp}.{int(t % 1 * 1000):03d}+03:00"
            stream = name + UTM if b"type=\"utm\"" in msg or b"type=utm" in msg else name
            groups.setdefault((stream, hour), []).append(raw_line(full, ip, msg))
            s = self.stats[name]
            s["count"] += 1
            s["last"] = full
            if b'type="traffic"' in msg or b"type=traffic" in msg:
                s["traffic_last"] = full
        for i, ((stream, hour), lines) in enumerate(groups.items()):
            while True:  # disk dolu vb. durumda veriyi atma, bekle
                try:
                    writer.write(stream, hour, lines)
                    self.error = None
                    break
                except OSError as e:
                    self.error = f"Diske yazılamıyor: {e}"
                    log.error(self.error)
                    if self.stop.is_set():
                        return
                    time.sleep(2)

    def run(self):
        c, threads = self.cfg.collector, []
        if c["udp_port"]:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 << 20)
            self.rcvbuf = s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
            s.bind((c["bind"], c["udp_port"]))
            s.settimeout(1)
            threads.append(threading.Thread(target=self.udp, args=(s,), daemon=True))
        for port, tls in ((c["tcp_port"], False), (c["tls_port"], True)):
            if not port:
                continue
            ctx = None
            if tls:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                ctx.load_cert_chain(self.cfg.keys / "server.crt", self.cfg.keys / "server.key")
            s = socket.create_server((c["bind"], port))
            s.settimeout(1)
            threads.append(threading.Thread(target=self.accept, args=(s, ctx), daemon=True))
        for t in threads:
            t.start()
        log.info("Dinleniyor: %s", c)
        threading.Thread(target=self.health, daemon=True).start()
        writer = RawWriter(self.cfg.raw)
        while not self.stop.is_set():
            self.stop.wait(1)
            self.flush(writer)
        for t in threads:
            t.join(3)
        self.flush(writer)

    def check_drops(self):
        """Linux: tampon taştığı için çekirdeğin attığı UDP paketleri (Windows bunu soket bazında bildirmez)."""
        port = self.cfg.collector["udp_port"]
        try:
            with open("/proc/net/udp") as f:
                n = sum(int(x[-1]) for x in (line.split() for line in f.readlines()[1:]) if int(x[1].split(":")[1], 16) == port)
        except OSError:
            return
        if n > self.drops:
            self.drop_last = now().isoformat(timespec="seconds")
        self.drops = n

    def health(self):
        while True:
            try:
                self.check_drops()
                with self.lock:
                    h = {"time": now().isoformat(timespec="seconds"), "devices": {k: dict(v) for k, v in self.stats.items()},
                         "unknown": {k: dict(v) for k, v in self.unknown.items()}, "error": self.error, "queue": len(self.buf),
                         "rcvbuf": self.rcvbuf, "drops": self.drops, "drop_last": self.drop_last}
                write_json(self.cfg.state / "collector.json", h)
            except OSError as e:
                log.warning("durum yazılamadı: %s", e)
            time.sleep(5)


def split_frames(data):
    """RFC 6587: 'UZUNLUK SP MESAJ' ya da satır sonu ile ayrılmış mesajlar."""
    out, pos, n = [], 0, len(data)
    while pos < n:
        if data[pos] in b"\r\n\0 ":
            pos += 1
        elif 48 <= data[pos] <= 57:
            sp = data.find(b" ", pos, pos + 8)
            if sp < 0:
                if n - pos >= 8:
                    raise ValueError("geçersiz syslog çerçevesi")
                break
            if not data[pos:sp].isdigit():
                raise ValueError("geçersiz syslog çerçevesi")
            size = int(data[pos:sp])
            if size > MAX_MSG * 4:
                raise ValueError("çok büyük syslog mesajı")
            if sp + 1 + size > n:
                break
            out.append(data[sp + 1:sp + 1 + size])
            pos = sp + 1 + size
        else:
            nl = data.find(b"\n", pos)
            if nl < 0:
                if n - pos > MAX_MSG * 4:
                    raise ValueError("çok büyük syslog mesajı")
                break
            out.append(data[pos:nl])
            pos = nl + 1
    return out, data[pos:]


def main(cfg, stop):
    setup_logging(cfg, "collector")
    Collector(cfg, stop).run()
