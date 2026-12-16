"""python -m unittest discover tests"""
import gzip
import hashlib
import shutil
import sys
import tempfile
import unittest
import zipfile
from datetime import datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

sys.path.insert(0, str(Path(__file__).parents[1]))
from tunalogger import archive  # noqa: E402
from tunalogger.collector import split_frames  # noqa: E402
from tunalogger.common import Config, RawWriter, now, raw_line  # noqa: E402
from tunalogger.indexer import Indexer, index_import, live_files  # noqa: E402
from tunalogger.parser import parse_dhcp, parse_forti  # noqa: E402
from tunalogger.queries import Query, Store, lookup  # noqa: E402

TRAFFIC = ('<189>date={d} time={t} devname="F" devid="X" tz="+0300" logid="{lid}" type="traffic" subtype="forward" level="notice" srcip=10.1.0.20 srcport=5000 '
           'dstip=198.51.100.9 dstport=443 proto=6 action="{a}" policyid=4 user="ayse" service="HTTPS" transip=203.0.113.201 transport={np} '
           'duration={dur} sentbyte=100 rcvdbyte=1000 srcmac="02:00:00:00:00:01" sessionid=7{x}')


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "dhcp").mkdir()
        (self.tmp / "c.toml").write_text(f'data_dir = "{(self.tmp / "data").as_posix()}"\n[[firewall]]\nname="FW1"\nips=["127.0.0.2"]\n'
                                         f'[[dhcp]]\nname="DHCP1"\npath="{(self.tmp / "dhcp").as_posix()}"\n', encoding="utf-8")
        self.cfg = Config(self.tmp / "c.toml")
        archive.init_keys(self.cfg, ["localhost", "127.0.0.1"])
        self.w = RawWriter(self.cfg.raw)
        self.day = now().replace(hour=0, minute=0, second=0, microsecond=0, tzinfo=None) - timedelta(days=2)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def put(self, t, stream="FW1", **k):
        k = {"lid": "0000000013", "a": "close", "np": 40000, "dur": 60, "x": ""} | k
        m = TRAFFIC.format(d=t.strftime("%Y-%m-%d"), t=t.strftime("%H:%M:%S"), **k).encode()
        self.w.write(stream, t.strftime("%Y-%m-%d %H"), [raw_line(t.isoformat() + "+03:00", "127.0.0.2", m)])

    def query(self):
        return Query(Store(self.cfg), self.cfg.index, self.day, self.day + timedelta(days=2))

    def sealed(self):
        for hour in (9, 10):
            self.put(self.day + timedelta(hours=hour))
        self.put(self.day + timedelta(days=1, hours=9))
        ix = Indexer(self.cfg)
        ix.process_raw()
        ix.daily()
        self.assertEqual(ix.errors, {})
        return self.day.strftime("%Y-%m-%d")


class KamuSM(unittest.TestCase):
    def test_identity(self):
        """Başlık: SEQUENCE { müşteri no, tuz, yineleme, IV, AES-256-CBC(özet) }"""
        digest = hashlib.sha256(b"x").digest()
        raw = bytes.fromhex(archive.kamusm_identity("200", "gizli", digest))
        self.assertEqual(raw[:2], bytes([0x30, len(raw) - 2]))
        parts, i = [], 2
        while i < len(raw):
            parts.append((raw[i], raw[i + 2:i + 2 + raw[i + 1]]))
            i += 2 + raw[i + 1]
        self.assertEqual([p[0] for p in parts], [2, 4, 2, 4, 4])
        cust, salt, it, iv, enc = [p[1] for p in parts]
        self.assertEqual((cust, it), (b"\x00\xc8", b"\x64"))
        d = Cipher(algorithms.AES(hashlib.pbkdf2_hmac("sha256", b"gizli", salt, 100, 32)), modes.CBC(iv)).decryptor()
        self.assertEqual(d.update(enc) + d.finalize(), digest + b"\x10" * 16)


class Parsing(unittest.TestCase):
    def test_frames(self):
        self.assertEqual(split_frames(b"5 hello6 wor"), ([b"hello"], b"6 wor"))
        self.assertEqual(split_frames(b"<189>a=1\n<189>b"), ([b"<189>a=1"], b"<189>b"))
        self.assertEqual(split_frames(b"3 a\nb5 12345"), ([b"a\nb", b"12345"], b""))
        for bad in (b"12a45678 x", b"999999999 x"):
            with self.assertRaises(ValueError):
                split_frames(bad)

    def test_eventtime_units(self):
        for v in ("1765800000", "1765800000000", "1765800000000000000"):
            _, r = parse_forti("F", None, f'type="event" subtype="vpn" eventtime={v} user="N/A" msg="a \\"b\\" c"')
            self.assertEqual(r["ts"], datetime(2025, 12, 15, 15, 0))
            self.assertIsNone(r["user"])
            self.assertEqual(r["msg"], 'a "b" c')

    def test_interim_delta(self):
        _, r = parse_forti("F", datetime.now(), 'type=traffic logid=0000000020 sentbyte=900 rcvdbyte=900 sentdelta=10 rcvddelta=20')
        self.assertEqual((r["sent"], r["rcvd"], r["final"]), (10, 20, False))

    def test_dhcp(self):
        _, r = parse_dhcp("D", None, "10,12/01/26,09:05:00,Assign,10.1.0.20,PC1.local,00155DABCDEF,,1,0,,,,,,,,,0")
        self.assertEqual((r["ts"], r["mac"]), (datetime(2026, 12, 1, 9, 5), "00:15:5d:ab:cd:ef"))
        self.assertIsNone(parse_dhcp("D", None, "ID,Date,Time,Description,IP Address,Host Name,MAC Address"))


class Pipeline(Base):
    def test_no_duplicates_after_crash(self):
        t = self.day + timedelta(hours=9)
        self.put(t)
        ix = Indexer(self.cfg)
        p = next(self.cfg.raw.glob("FW1/*/*.log"))
        with open(p, "rb") as f:  # parça yazıldı ama konum kaydedilemeden çöktü
            ix.index_lines(self.cfg.index, "FW1", p.parent.name, p.stem, f, False)
        self.put(t + timedelta(minutes=1))
        ix = Indexer(self.cfg)
        ix.process_raw()
        self.assertEqual(self.query().access(count=True)[0]["n"], 2)
        self.assertFalse(list(self.cfg.raw.glob("FW1/*/*.log")))
        self.put(t + timedelta(minutes=2))  # mühürlü saate yeni veri: eski dosya değişmez, yeni parça açılır
        ix.process_raw()
        ix.daily()
        self.assertEqual(self.query().access(count=True)[0]["n"], 3)
        self.assertEqual(len(live_files(self.cfg.index, "traffic", p.parent.name)), 1)
        self.assertEqual(archive.verify_day(self.cfg, p.parent.name)["errors"], [])

    def test_tamper_detection(self):
        d = self.sealed()
        self.assertEqual(archive.verify_day(self.cfg, d)["errors"], [])
        f = sorted(self.cfg.raw.glob(f"FW1/{d}/*.gz"))
        good = f[0].read_bytes()
        f[0].write_bytes(gzip.compress(gzip.decompress(good).replace(b"ayse", b"mert")))
        self.assertIn("içerik değişmiş", archive.verify_day(self.cfg, d)["errors"][0])
        f[0].unlink()
        self.assertIn("dosya yok", archive.verify_day(self.cfg, d)["errors"][0])
        f[0].write_bytes(good)
        m = self.cfg.manifests / f"{d}.json"
        m.write_bytes(m.read_bytes().replace(b'"lines": 1', b'"lines": 2', 1))
        self.assertIn("Manifest imzası geçersiz", archive.verify_day(self.cfg, d)["errors"])
        nxt = (self.day + timedelta(days=1)).strftime("%Y-%m-%d")
        self.assertTrue(any("Zincir kopuk" in e for e in archive.verify_day(self.cfg, nxt)["errors"]))

    def test_empty_days_are_chained(self):
        self.put(self.day - timedelta(days=3))
        ix = Indexer(self.cfg)
        ix.process_raw()
        ix.daily()
        self.assertEqual(len(archive.manifest_days(self.cfg)), 5)

    def test_retention(self):
        d = self.sealed()
        self.cfg.retention["access_days"] = 1
        archive.purge(self.cfg)
        self.assertFalse((self.cfg.raw / "FW1" / d).exists())
        r = archive.verify_day(self.cfg, d)
        self.assertEqual(r["errors"], [])
        self.assertTrue(any("süresi" in x for x in r["warnings"]))

    def test_dhcp_weekly_overwrite_and_mac_join(self):
        f = self.tmp / "dhcp" / "DhcpSrvLog-Mon.log"
        t = self.day + timedelta(hours=8)
        row = lambda e, t, mac: f"{e},{t:%m/%d/%y,%H:%M:%S},X,10.1.0.20,PC1.local,{mac},,1,0,,,,,,,,,0\r\n"
        f.write_text("Microsoft DHCP Service Activity Log\r\nID,Date,Time,...\r\n" + row(10, t - timedelta(days=7), "00155D000001"))
        ix = Indexer(self.cfg)
        ix.collect_dhcp()
        ix.collect_dhcp()
        raw = lambda: b"".join(p.read_bytes() for p in self.cfg.raw.glob("DHCP1/*/*.log")).count(b"\n")
        self.assertEqual(raw(), 1)
        f.write_text("Microsoft DHCP Service Activity Log\r\nID,Date,Time,...\r\n" + row(10, t, "00155D000002") + row(12, t + timedelta(hours=4), "00155D000002"))
        ix.collect_dhcp()
        self.assertEqual(raw(), 3)
        self.put(self.day + timedelta(hours=9))
        self.put(self.day + timedelta(hours=14))
        ix.process_raw()
        # DHCP dosyaları alım gününde (bugün) bölümlenir; sorgu penceresi bugünü kapsamalı
        q = Query(Store(self.cfg), self.cfg.index, self.day, now().replace(tzinfo=None))
        rows = q.access(order="ts ASC")
        self.assertEqual([(r["mac"], r["mac_src"]) for r in rows], [("00:15:5d:00:00:02", "DHCP"), ("02:00:00:00:00:01", "FortiGate")])

    def test_lookup_long_session(self):
        """10 saatlik oturum, ortasındaki bir an için sorulduğunda bulunmalı."""
        self.put(self.day + timedelta(hours=20), dur=36000, np=41000)
        self.put(self.day + timedelta(hours=20), dur=60, np=41001)
        Indexer(self.cfg).process_raw()
        s, mid = Store(self.cfg), self.day + timedelta(hours=15)
        rows = lookup(s, self.cfg.index, mid, 2, "203.0.113.201", 41000)
        self.assertEqual([(r["user"], r["srcip"]) for r in rows], [("ayse", "10.1.0.20")])
        self.assertEqual(lookup(s, self.cfg.index, mid, 2, "203.0.113.201", 41001), [])


    def test_mac_history_and_traffic(self):
        """Aynı IP'yi sırayla iki cihaz kullanır; trafik yalnızca o dönemde IP'yi tutan cihaza yazılmalı."""
        a, b, at = "00155D000002", "00155D000003", lambda n: self.day + timedelta(hours=n)
        row = lambda e, n, ip, m: f"{e},{at(n):%m/%d/%y,%H:%M:%S},X,{ip},PC1.local,{m},,1,0,,,,,,,,,0\r\n"
        (self.tmp / "dhcp" / "DhcpSrvLog-Mon.log").write_text("ID,Date,Time,...\r\n" + row(10, 8, "10.1.0.20", a) + row(11, 9, "10.1.0.20", a)
            + row(12, 10, "10.1.0.20", a) + row(10, 11, "10.1.0.20", b) + row(10, 12, "10.1.0.21", a) + row(10, 14, "10.1.0.20", a) + row(10, 16, "10.1.0.20", b))
        ix = Indexer(self.cfg)
        ix.collect_dhcp()
        for n in (9, 13, 15, 17):
            self.put(at(n) + timedelta(minutes=30))
        ix.process_raw()
        q = Query(Store(self.cfg), self.cfg.index, self.day, at(24))
        mac = "00:15:5d:00:00:02"
        self.assertEqual([(r["ip"], r["first_ts"], r["last_ts"], r["end_ts"], r["records"]) for r in q.mac_history(mac)],
                         [("10.1.0.20", at(14), at(14), at(16), 1), ("10.1.0.21", at(12), at(12), None, 1), ("10.1.0.20", at(8), at(9), at(10), 2)])
        self.assertEqual(q.mac_history(mac)[0]["reason"], "IP başka cihaza verildi: 00:15:5d:00:00:03")
        self.assertEqual([r["end_ts"].hour for r in q.access(mac=mac)], [15, 9])
        self.assertEqual([r["end_ts"].hour for r in q.access(mac=mac, limit=1, offset=1)], [9])
        s = q.access(mac=mac, summary=True)
        self.assertEqual([(r["ip"], r["n"], r["sent"], r["mac_src"]) for r in s], [("10.1.0.20", 2, 200, "DHCP")])
        self.assertEqual(q.access(mac="02:00:00:00:00:01"), [])  # yönlendiricinin MAC'i, DHCP kaydı varken cihaz sayılmaz
        late = Query(Store(self.cfg), self.cfg.index, at(13), at(13.5))
        self.assertEqual([r["ip"] for r in late.mac_history(mac)], ["10.1.0.21"])


class Packages(Base):
    def test_export_import(self):
        d = self.sealed()
        pkg = self.tmp / "p.zip"
        archive.export_days(self.cfg, [d], pkg)
        dest = self.tmp / "imp"
        dest.mkdir()
        meta, res = archive.unpack(self.cfg, pkg, dest)
        self.assertEqual((meta["days"], res[0]["errors"]), ([d], []))
        index_import(self.cfg, dest, set(meta["dhcp"]))
        shutil.rmtree(self.cfg.index)  # canlı dizin tamamen boşken paket sorgulanabilmeli
        self.cfg.index.mkdir()
        q = Query(Store(self.cfg), self.cfg.index, self.day, self.day + timedelta(days=1), imported=dest / "index")
        self.assertEqual(len(q.access()), 2)

    def test_tampered_package(self):
        d = self.sealed()
        pkg, bad = self.tmp / "p.zip", self.tmp / "b.zip"
        archive.export_days(self.cfg, [d], pkg)

        def rebuild(change=None, add=None, drop=None):
            with zipfile.ZipFile(pkg) as a, zipfile.ZipFile(bad, "w") as b:
                hit = False
                for n in a.namelist():
                    data = a.read(n)
                    if n.startswith("raw/") and not hit:
                        hit = True
                        if drop:
                            continue
                        data = change(data) if change else data
                    b.writestr(n, data)
                if add:
                    b.writestr(add, b"x")
            dest = Path(tempfile.mkdtemp(dir=self.tmp))
            return archive.unpack(self.cfg, bad, dest)[1][0]["errors"]
        self.assertIn("içerik değişmiş", rebuild(change=lambda x: x + b"x")[0])
        self.assertIn("pakette yok", rebuild(drop=True)[0])
        for name in ("../../evil.txt", "raw/../x.log.gz", "raw/FW1/2026-01-01/09.log.gz"):
            with self.assertRaises(ValueError):
                rebuild(add=name)
        self.assertFalse((self.tmp.parent / "evil.txt").exists())

    def test_export_blocks_corrupt_archive(self):
        d = self.sealed()
        f = next(self.cfg.raw.glob(f"FW1/{d}/*.gz"))
        f.write_bytes(f.read_bytes() + b"x")
        with self.assertRaises(ValueError):
            archive.export_days(self.cfg, [d], self.tmp / "p.zip")
        self.assertEqual(list(self.tmp.glob("p.zip*")), [])


if __name__ == "__main__":
    unittest.main()
