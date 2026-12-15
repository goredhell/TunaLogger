"""SENTETİK FortiGate + DHCP verisi üretir. Yalnızca deneme kurulumunda kullanın, gerçek arşive karıştırmayın.

  python tools/simulate.py -c test.toml backfill --days 4 --per-day 60000
  python tools/simulate.py -c test.toml send --count 5000 [--tls]      (127.0.0.2/3/4 kaynaklarından)
"""
import argparse
import random
import socket
import ssl
import sys
import time
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))
from tunalogger.common import TZ, UTM, Config, RawWriter, now, raw_line  # noqa: E402

R = random.Random(5651)
NAMES = ["ayse.demir", "mehmet.kaya", "zeynep.arslan", "can.ozturk", "elif.sahin", "murat.celik", "deniz.aydin", "selin.koc", "emre.yildiz", "burak.acar"]
APPS = [("HTTPS.BROWSER", "Web.Client", "HTTPS", 443, 60), ("Microsoft.Teams", "Collaboration", "HTTPS", 443, 25), ("YouTube", "Video/Audio", "HTTPS", 443, 12),
        ("DNS", "Network.Service", "DNS", 53, 60), ("Microsoft.Outlook.Office.365", "Email", "HTTPS", 443, 18), ("BitTorrent", "P2P", "tcp/6881", 6881, 1)]
SITES = [("www.ornek-haber.example", "News and Media"), ("portal.ornek.example", "Business"), ("video.ornek.example", "Streaming Media and Download"), ("bahis.ornek.example", "Gambling")]
COUNTRIES = ["Turkey", "United States", "Germany", "Netherlands", "Ireland"]


def client(dev):
    i = R.randrange(40)
    return i, f"10.{dev}.0.{20 + i}", f"00155d{dev:02x}00{i:02x}", f"PC-{dev}{i:03d}"


def head(t, dev, typ, sub, logid, level="notice"):
    return (f'<189>date={t:%Y-%m-%d} time={t:%H:%M:%S} devname="FGT-{dev}" devid="FGT60F000000000{dev}" eventtime={int(t.timestamp() * 1e9)} '
            f'tz="+0300" logid="{logid}" type="{typ}" subtype="{sub}" level="{level}" vd="root" ')


def traffic(t, dev):
    i, ip, _, host = client(dev)
    app, cat, svc, port, _ = R.choices(APPS, [a[4] for a in APPS])[0]
    dst = f"{R.choice(['198.51.100', '203.0.113', '192.0.2'])}.{R.randrange(1, 60)}"
    deny = R.random() < .04 or app == "BitTorrent"
    user = f'user="{NAMES[i % 10]}" group="Personel" ' if i < 25 else ""
    dur = 0 if deny else int(R.expovariate(1 / 60))
    sent, rcvd = (0, 0) if deny else (int(R.lognormvariate(8, 1.5)), int(R.lognormvariate(10, 2)))
    nat = "" if deny else f'trandisp="snat" transip=203.0.113.{200 + dev} transport={R.randrange(1024, 65000)} '
    return (head(t, dev, "traffic", "forward", "0000000013") + f'srcip={ip} srcport={R.randrange(49152, 65535)} srcintf="lan" srcintfrole="lan" dstip={dst} '
            f'dstport={port} dstintf="wan1" dstintfrole="wan" srccountry="Reserved" dstcountry="{R.choice(COUNTRIES)}" sessionid={R.randrange(10**8)} proto={17 if port == 53 else 6} '
            f'action="{"deny" if deny else "close"}" policyid={3 + dev} policytype="policy" policyname="LAN-Internet" {user}service="{svc}" {nat}app="{app}" appcat="{cat}" '
            f'duration={dur} sentbyte={sent} rcvdbyte={rcvd} sentpkt=12 rcvdpkt=20 mastersrcmac="02:00:00:00:00:0{dev}" srcmac="02:00:00:00:00:0{dev}" srcserver=0').encode()


def web(t, dev, sid=0):
    i, ip, _, _ = client(dev)
    host, cat = R.choices(SITES, [10, 8, 5, 1])[0]
    b = cat == "Gambling"
    return (head(t, dev, "utm", "webfilter", "0316013056" if b else "0317013312") + f'policyid=4 user="{NAMES[i % 10]}" srcip={ip} srcport=50001 dstip=198.51.100.7 dstport=443 proto=6 '
            f'sessionid={sid} service="HTTPS" hostname="{host}" action="{"blocked" if b else "passthrough"}" url="https://{host}/" catdesc="{cat}" msg="URL belongs to {"a denied" if b else "an allowed"} category"').encode()


def vpn(t, dev):
    """(zaman, mesaj) çiftleri: bağlanma, kopma, ara sıra hatalı giriş."""
    u, tid, rem, tip = R.choice(NAMES), R.randrange(10 ** 9), f"192.0.2.{R.randrange(100, 250)}", f"10.212.134.{R.randrange(2, 250)}"
    if R.random() < .2:
        return [(t, (head(t, dev, "event", "vpn", "0101039426", "alert") + f'logdesc="SSL VPN login fail" action="ssl-login-fail" tunneltype="ssl-web" tunnelid=0 remip={rem} '
                     f'user="{u}" group="N/A" reason="sslvpn_login_permission_denied" msg="SSL user failed to logged in"').encode())]
    sec = R.randrange(600, 20000)
    body = f'tunneltype="ssl-tunnel" tunnelid={tid} remip={rem} tunnelip={tip} user="{u}" group="VPN-Users" '
    e = t + timedelta(seconds=sec)
    return [(t, (head(t, dev, "event", "vpn", "0101039947", "information") + 'logdesc="SSL VPN tunnel up" action="tunnel-up" ' + body + 'msg="SSL tunnel established"').encode()),
            (e, (head(e, dev, "event", "vpn", "0101039948", "information") + 'logdesc="SSL VPN tunnel down" action="tunnel-down" ' + body
                 + f'duration={sec} sentbyte={R.randrange(10**8)} rcvdbyte={R.randrange(10**7)} reason="User requested termination" msg="SSL tunnel shutdown"').encode())]


def admin(t, dev):
    return (head(t, dev, "event", "system", "0100044547", "information") + 'logdesc="Object attribute configured" user="admin" ui="GUI(10.1.0.5)" action="Edit" cfgpath="firewall.policy" '
            'cfgobj="4" cfgattr="logtraffic[utm->all]" msg="Edit firewall.policy 4"').encode()


def perf(t, dev):
    """FortiGate performans logu; mesai saatlerinde yükselir."""
    busy = max(0, 1 - abs(t.hour + t.minute / 60 - 13) / 7)
    return (head(t, dev, "event", "system", "0100040704") + f'logdesc="System performance statistics" action="perf-stats" cpu={int(6 + 45 * busy + R.randrange(8))} '
            f'mem={int(48 + 14 * busy + R.randrange(3))} totalsession={int(900 + 9000 * busy + R.randrange(500))} disk=1 bandwidth="{int(20000 + 160000 * busy * R.uniform(.7, 1.2))}/'
            f'{int(6000 + 40000 * busy * R.uniform(.7, 1.2))}" setuprate={int(10 + 90 * busy)} disklograte=0 fazlograte=0 msg="Performance statistics"').encode()


def fgt_dhcp(t, dev, i):
    return (head(t, dev, "event", "system", "0100026001", "information") + f'logdesc="DHCP Ack log" interface="misafir" dhcp_msg="Ack" mac="02:AA:00:00:0{dev}:{i:02X}" '
            f'ip=172.16.0.{20 + i} lease=28800 hostname="telefon-{i}" msg="DHCP server sends a DHCPACK"').encode()


def dhcp_lines(dev, t):
    return [f"{e:02d},{t:%m/%d/%y,%H:%M:%S},{'Assign' if e == 10 else 'Renew'},10.{dev}.0.{20 + i},PC-{dev}{i:03d}.ornek.local,00155D{dev:02X}00{i:02X},,{i},0,,,,,,,,,0"
            for i in range(40) for e in (10,)]


def backfill(cfg, days, per_day):
    w, t0 = RawWriter(cfg.raw), now().replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=days)
    buckets = {}

    def put(t, stream, msg):
        if t < now() - timedelta(seconds=5):
            buckets.setdefault((stream, f"{t:%Y-%m-%d %H}"), []).append((t, raw_line(t.isoformat(timespec="milliseconds"), "sim", msg)))
    for d in range(days + 1):
        for dev, fw in enumerate(cfg.firewalls, 1):
            for _ in range(per_day // len(cfg.firewalls)):
                h = min(23.99, max(0, R.gauss(13, 3.5)))
                t = t0 + timedelta(days=d, hours=h)
                m = traffic(t, dev)
                put(t, fw["name"], m)
                if R.random() < .15:
                    put(t, fw["name"] + UTM, web(t, dev, int(m.split(b"sessionid=")[1].split()[0])))
            for n in range(288):
                t = t0 + timedelta(days=d, minutes=5 * n, seconds=R.randrange(5))
                put(t, fw["name"], perf(t, dev))
            for i in range(10):
                t = t0 + timedelta(days=d, hours=9, minutes=i)
                put(t, fw["name"], fgt_dhcp(t, dev, i))
            for _ in range(12):
                for t, m in vpn(t0 + timedelta(days=d, hours=R.uniform(7, 20)), dev):
                    put(t, fw["name"], m)
            t = t0 + timedelta(days=d, hours=10)
            put(t, fw["name"], admin(t, dev))
            if cfg.dhcp:
                t = t0 + timedelta(days=d, hours=0, minutes=5)
                for x in dhcp_lines(dev, t):
                    put(t, cfg.dhcp[0]["name"], x.encode())
    for (stream, hour), rows in sorted(buckets.items()):
        w.write(stream, hour, [x for _, x in sorted(rows)])
    print(sum(map(len, buckets.values())), "satır yazıldı")


def send(cfg, count, tls, rate=0):
    socks = []
    for fw in cfg.firewalls:
        src = fw["ips"][0]
        if tls:
            ctx = ssl.create_default_context(cafile=str(cfg.keys / "server.crt"))
            c = socket.create_connection(("127.0.0.1", cfg.collector["tls_port"]), source_address=(src, 0))
            socks.append(ctx.wrap_socket(c, server_hostname="localhost"))
        else:
            c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            c.bind((src, 0))
            c.connect(("127.0.0.1", cfg.collector["udp_port"]))
            socks.append(c)
    begin = time.time()
    for n in range(count):
        dev = n % len(socks) + 1
        m = traffic(now(), dev)
        if rate and n % 50 == 0:
            time.sleep(max(0, begin + n / rate - time.time()))
        socks[dev - 1].sendall(f"{len(m)} ".encode() + m if tls else m)
    for c in socks:
        try:
            (c.unwrap() if tls else c).close()
        except OSError:
            pass
    print(count, "mesaj gönderildi")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("-c", "--config", required=True)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("backfill")
    p.add_argument("--days", type=int, default=4)
    p.add_argument("--per-day", type=int, default=60000)
    p = sub.add_parser("send")
    p.add_argument("--count", type=int, default=5000)
    p.add_argument("--tls", action="store_true")
    p.add_argument("--rate", type=int, default=0, help="saniyedeki mesaj; 0 = sınırsız")
    a = ap.parse_args()
    c = Config(a.config)
    backfill(c, a.days, a.per_day) if a.cmd == "backfill" else send(c, a.count, a.tls, a.rate)
