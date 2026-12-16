"""5651 arşivi: mühürleme, günlük imzalı manifest zinciri, zaman damgası, doğrulama, dışa/içe aktarma."""
import base64
import gzip
import hashlib
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import socket
import subprocess
import urllib.request
import zipfile
from datetime import date, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from rfc3161_client import HashAlgorithm, TimestampRequestBuilder, VerifierBuilder, decode_timestamp_response

from .common import TZ, now, read_json, replace, try_unlink, write_bytes, write_json

log = logging.getLogger("archive")
SEG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9.-]*/\d{4}-\d\d-\d\d/\d\d(-\d+)?\.log\.gz")
DAYS = "????-??-??"


# ---------- anahtarlar ----------
def make_cert(cn, key, days, server_names=None):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    n = datetime.now(TZ)
    b = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(n - timedelta(days=1)).not_valid_after(n + timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=server_names is not None, path_length=None), True))
    if server_names is not None:
        alt = []
        for s in server_names:
            try:
                alt.append(x509.IPAddress(ipaddress.ip_address(s)))
            except ValueError:
                alt.append(x509.DNSName(s))
        b = (b.add_extension(x509.SubjectAlternativeName(alt), False)
             .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False))
    return b.sign(key, hashes.SHA256())


def save_pair(key, cert, kpath, cpath):
    write_bytes(kpath, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    write_bytes(cpath, cert.public_bytes(serialization.Encoding.PEM))


def init_keys(cfg, names):
    if not (cfg.keys / "signing.key").exists():
        k = ec.generate_private_key(ec.SECP256R1())
        save_pair(k, make_cert("TunaLogger 5651 imza", k, 7300), cfg.keys / "signing.key", cfg.keys / "signing.crt")
    if not (cfg.keys / "server.key").exists():
        k = rsa.generate_private_key(65537, 3072)
        save_pair(k, make_cert(names[0], k, 825, names), cfg.keys / "server.key", cfg.keys / "server.crt")
    if not (cfg.keys / "session.key").exists():
        write_bytes(cfg.keys / "session.key", secrets.token_bytes(32))


def load_cert(path):
    return x509.load_pem_x509_certificate(Path(path).read_bytes())


def fingerprint(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


# ---------- mühürleme ----------
def sha_file(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def seal(cfg, path):
    """Tamamlanan saatlik ham dosyayı sıkıştırır, özetini kaydeder, aslını siler."""
    path = Path(path)
    gz, tmp = Path(f"{path}.gz"), Path(f"{path}.gz.tmp")
    rel = gz.relative_to(cfg.raw).as_posix()
    raw_hash, lines, size = hashlib.sha256(), 0, 0
    with open(path, "rb") as src, open(tmp, "wb") as out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0, compresslevel=6) as z:
            while chunk := src.read(1 << 20):
                raw_hash.update(chunk)
                lines += chunk.count(b"\n")
                size += len(chunk)
                z.write(chunk)
        out.flush()
        os.fsync(out.fileno())
    meta = {"path": rel, "sha256": sha_file(tmp), "sha256_raw": raw_hash.hexdigest(), "lines": lines, "bytes_raw": size,
            "bytes": tmp.stat().st_size, "sealed_at": now().isoformat(timespec="seconds")}
    d = cfg.state / "segments" / path.parent.name
    d.mkdir(parents=True, exist_ok=True)
    write_json(d / (rel.replace("/", "~") + ".json"), meta)
    replace(tmp, gz)
    os.unlink(path)
    return meta


def manifest_days(cfg):
    return sorted(p.stem for p in cfg.manifests.glob(f"{DAYS}.json"))


def next_manifest_day(cfg):
    done = manifest_days(cfg)
    if done:
        return date.fromisoformat(done[-1]) + timedelta(days=1), done[-1]
    raw = sorted({p.name for p in cfg.raw.glob(f"*/{DAYS}")})
    return (date.fromisoformat(raw[0]) if raw else None), None


def build_manifests(cfg, today=None):
    """Dün dahil, eksik her gün için sırayla manifest üretir. Boş günler de zincire girer."""
    made, today = [], today or now().date()
    while True:
        day, prev = next_manifest_day(cfg)
        if not day or day >= today:
            return made
        d = day.isoformat()
        if any(cfg.raw.glob(f"*/{d}/*.log")):
            return made  # henüz mühürlenmemiş parça var
        segs, problems = [], []
        recorded = {m["path"]: m for p in sorted((cfg.state / "segments" / d).glob("*.json")) if (m := read_json(p))}
        for gz in sorted(cfg.raw.glob(f"*/{d}/*.log.gz")):
            rel, h = gz.relative_to(cfg.raw).as_posix(), sha_file(gz)
            m = recorded.pop(rel, None)
            if not m:
                problems.append(f"{rel}: mühür kaydı yok")
                m = {"path": rel, "lines": None, "bytes": gz.stat().st_size, "sealed_at": None}
            elif m["sha256"] != h:
                problems.append(f"{rel}: mühürlendikten sonra değişmiş")
            segs.append(m | {"sha256": h})
        problems += [f"{rel}: mühürlendikten sonra silinmiş" for rel in recorded]
        body = {"format": "tunalogger-5651-v1", "day": d, "created": now().isoformat(timespec="seconds"),
                "host": socket.gethostname(), "previous_day": prev,
                "previous_manifest_sha256": sha_file(cfg.manifests / f"{prev}.json") if prev else None,
                "signing_cert_sha256": fingerprint(load_cert(cfg.keys / "signing.crt")),
                "problems": problems, "segments": segs}
        data = json.dumps(body, ensure_ascii=False, indent=1).encode()
        key = serialization.load_pem_private_key((cfg.keys / "signing.key").read_bytes(), None)
        # Önce imza: .json varsa gün bitmiş sayılır
        write_bytes(cfg.manifests / f"{d}.json.sig", key.sign(data, ec.ECDSA(hashes.SHA256())))
        write_bytes(cfg.manifests / f"{d}.json", data)
        shutil.rmtree(cfg.state / "segments" / d, ignore_errors=True)
        log.info("%s manifesti imzalandı: %d parça, %d sorun", d, len(segs), len(problems))
        made.append(d)


# ---------- zaman damgası ----------
def tsa_enabled(cfg):
    return bool(cfg.timestamp["url"] or cfg.timestamp["command"])


def pending_stamps(cfg):
    return [d for d in manifest_days(cfg) if not (cfg.manifests / f"{d}.json.tsr").exists()]


def kamusm_identity(customer, password, digest, iterations=100):
    """Kamu SM sunucusunun RFC 3161'e ek olarak istediği "identity" başlığı: özet, paroladan türetilen anahtarla şifrelenir."""
    iv = os.urandom(16)  # Kamu SM istemcileri tuz ve IV için aynı değeri kullanır
    key = hashlib.pbkdf2_hmac("sha256", password.encode(), iv, iterations, 32)
    pad = padding.PKCS7(128).padder()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    body = enc.update(pad.update(digest) + pad.finalize()) + enc.finalize()

    def der(tag, v):
        assert len(v) < 128
        return bytes([tag, len(v)]) + v

    def num(n):
        return der(2, n.to_bytes(n.bit_length() // 8 + 1, "big"))
    return der(0x30, num(int(customer)) + der(4, iv) + num(iterations) + der(4, iv) + der(4, body)).hex()


def stamp(cfg, day):
    sig = cfg.manifests / f"{day}.json.sig"
    out = cfg.manifests / f"{day}.json.tsr"
    blob = request_stamp(cfg, sig, Path(f"{out}.tmp"))
    # Önce saklanır: kök sertifika ayarı yanlışsa her denemede yeniden kontör harcanmasın. Arşiv doğrulaması hatayı gösterir.
    write_bytes(out, blob)
    try:
        return check_stamp(blob, sig.read_bytes(), cfg.timestamp["ca_file"])
    except Exception as e:
        raise RuntimeError(f"{day} damgası alındı ama ca_file ile doğrulanamadı, kök sertifikayı denetleyin: {e}") from e


def request_stamp(cfg, sig, tmp):
    """Damga imza dosyasının özeti üzerinedir; dışarıya yalnızca bu 32 baytlık özet gider."""
    t = cfg.timestamp
    data = sig.read_bytes()
    if t["command"]:
        cmd = [a.replace("{file}", str(sig)).replace("{out}", str(tmp)) for a in t["command"]]
        r = subprocess.run(cmd, capture_output=True, timeout=120)
        if r.returncode or not tmp.exists():
            raise RuntimeError(f"Damga komutu başarısız (kod {r.returncode})")
        blob = tmp.read_bytes()
        tmp.unlink()
    else:
        req = (TimestampRequestBuilder().data(data).hash_algorithm(HashAlgorithm.SHA256)
               .nonce(nonce=True).cert_request(cert_request=True).build())
        h = {"Content-Type": "application/timestamp-query", "Accept": "application/timestamp-reply", "User-Agent": "tsa-client"}
        if t["provider"] == "kamusm":
            if not str(t["username"]).isdigit() or not t["password"]:
                raise RuntimeError("Kamu SM için username müşteri numarası (yalnızca rakam) olmalı, password boş olmamalı")
            h["identity"] = kamusm_identity(t["username"], t["password"], hashlib.sha256(data).digest())
        elif t["username"]:
            h["Authorization"] = "Basic " + base64.b64encode(f"{t['username']}:{t['password']}".encode()).decode()
        with urllib.request.urlopen(urllib.request.Request(t["url"], req.as_bytes(), h), timeout=30) as r:
            blob = r.read(1 << 20)
        try:
            resp = decode_stamp(blob)
        except Exception:
            raise RuntimeError("Sunucu zaman damgası yerine anlaşılmayan bir yanıt verdi; adresi, hesabı ve kontörü denetleyin") from None
        if resp.status not in (0, 1):
            raise RuntimeError(f"Damga sunucusu reddetti (hesap, parola ya da kontör): {resp.status_string}")
        if resp.tst_info.nonce != req.nonce:
            raise RuntimeError("Damga yanıtı isteğe ait değil")
    check_stamp(blob, data, "")
    return blob


def load_certs(path):
    """PEM (birden çok olabilir) ya da sağlayıcıların yayımladığı ikili .crt/.cer."""
    raw = Path(path).read_bytes()
    return x509.load_pem_x509_certificates(raw) if b"-----BEGIN" in raw else [x509.load_der_x509_certificate(raw)]


def _tlv(b, pos):
    """DER öğesi: (içerik başı, öğe sonu)."""
    n, i = b[pos + 1], pos + 2
    if n & 0x80:
        k = n & 0x7F
        if not 1 <= k <= 4:
            raise ValueError("Desteklenmeyen ASN.1 uzunluğu")
        n, i = int.from_bytes(b[i:i + k], "big"), i + k
    if i + n > len(b):
        raise ValueError("Eksik ASN.1 verisi")
    return i, i + n


def decode_stamp(blob):
    """Bazı sağlayıcılar (ör. DigiCert) yanıttaki sertifika kümesini DER sırasına koymaz ve katı ayrıştırıcı reddeder.
    Bu küme imza kapsamında değildir; yalnızca bellekte sıralanır, diske özgün yanıt yazılır."""
    try:
        return decode_timestamp_response(blob)
    except ValueError:
        pos, _ = _tlv(blob, 0)                  # TimeStampResp
        _, pos = _tlv(blob, pos)                # PKIStatusInfo atlanır
        pos, _ = _tlv(blob, pos)                # ContentInfo
        _, pos = _tlv(blob, pos)                # contentType atlanır
        pos, _ = _tlv(blob, pos)                # [0]
        pos, _ = _tlv(blob, pos)                # SignedData
        for _ in range(3):                      # version, digestAlgorithms, encapContentInfo
            _, pos = _tlv(blob, pos)
        if blob[pos] != 0xA0:
            raise
        start, end = _tlv(blob, pos)
        certs, i = [], start
        while i < end:
            _, j = _tlv(blob, i)
            certs.append(blob[i:j])
            i = j
        return decode_timestamp_response(blob[:start] + b"".join(sorted(certs)) + blob[end:])


def check_stamp(blob, data, ca_file):
    """Damganın bu veriye ait olduğunu, kök sertifika varsa imzasını da doğrular."""
    resp = decode_stamp(blob)
    digest = hashlib.sha256(data).digest()
    if resp.tst_info.message_imprint.message != digest:
        raise ValueError("Zaman damgası bu dosyaya ait değil")
    if ca_file:
        b = VerifierBuilder()
        for c in load_certs(ca_file):
            b = b.add_root_certificate(c)
        b.build().verify(resp, digest)
    return {"time": resp.tst_info.gen_time.astimezone(TZ).isoformat(timespec="seconds"), "trusted": bool(ca_file)}


# ---------- doğrulama ----------
def verify_manifest(mdir, day, cert, ca_file=""):
    """İmza + damga kontrolü. (manifest, sonuç) döndürür."""
    p = Path(mdir) / f"{day}.json"
    r = {"day": day, "errors": [], "warnings": [], "stamp": None, "segments": 0, "lines": 0}
    try:
        data, sig = p.read_bytes(), Path(f"{p}.sig").read_bytes()
        m = json.loads(data)
    except (FileNotFoundError, ValueError):
        r["errors"].append("Manifest ya da imza dosyası yok / okunamıyor")
        return None, r
    try:
        cert.public_key().verify(sig, data, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        r["errors"].append("Manifest imzası geçersiz")
    tsr = Path(f"{p}.tsr")
    if tsr.exists():
        try:
            r["stamp"] = check_stamp(tsr.read_bytes(), sig, ca_file)
            if not r["stamp"]["trusted"]:
                r["warnings"].append("Damga bu dosyaya ait; kök sertifika tanımlı olmadığı için sağlayıcısı doğrulanmadı")
        except Exception as e:
            r["errors"].append(f"Zaman damgası geçersiz: {e}")
    else:
        r["warnings"].append("Zaman damgası yok")
    r["segments"] = len(m["segments"])
    r["lines"] = sum(s["lines"] or 0 for s in m["segments"])
    r["errors"] += [f"Mühürleme sırasında saptandı: {x}" for x in m["problems"]]
    return m, r


def verify_day(cfg, day):
    m, r = verify_manifest(cfg.manifests, day, load_cert(cfg.keys / "signing.crt"), cfg.timestamp["ca_file"])
    if not m:
        return r
    if m["previous_day"]:
        prev = cfg.manifests / f"{m['previous_day']}.json"
        if not prev.exists():
            r["errors"].append(f"Zincir kopuk: {m['previous_day']} manifesti yok")
        elif sha_file(prev) != m["previous_manifest_sha256"]:
            r["errors"].append(f"Zincir kopuk: {m['previous_day']} manifesti değişmiş")
    listed, purged = set(), 0
    for s in m["segments"]:
        listed.add(s["path"])
        p = cfg.raw / s["path"]
        if p.exists():
            if sha_file(p) != s["sha256"]:
                r["errors"].append(f"{s['path']}: içerik değişmiş")
        elif is_expired(cfg, s["path"].split("/")[0], day):
            purged += 1
        else:
            r["errors"].append(f"{s['path']}: dosya yok")
    for p in cfg.raw.glob(f"*/{day}/*"):
        if (rel := p.relative_to(cfg.raw).as_posix()) not in listed:
            r["errors"].append(f"{rel}: manifestte olmayan dosya")
    if purged:
        r["warnings"].append(f"{purged} parça saklama süresi dolduğu için silinmiş")
    return r


def is_expired(cfg, stream, day):
    return date.fromisoformat(day) < now().date() - timedelta(days=cfg.days_for(stream))


def purge(cfg):
    """Süresi dolan ham log ve dizinleri siler. Yalnızca manifesti imzalanmış günlere dokunur."""
    for d in cfg.raw.glob(f"*/{DAYS}"):
        if is_expired(cfg, d.parent.name, d.name) and (cfg.manifests / f"{d.name}.json").exists():
            log.info("Saklama süresi doldu, siliniyor: %s/%s", d.parent.name, d.name)
            shutil.rmtree(d, ignore_errors=True)
    for d in cfg.index.glob(f"*/{DAYS}"):
        if is_expired(cfg, "x-utm" if d.parent.name == "web" else "x", d.name):
            shutil.rmtree(d, ignore_errors=True)


# ---------- dışa / içe aktarma ----------
README = """TunaLogger 5651 arşiv paketi
==========================
raw/        Saatlik ham loglar (gzip). Satır: alım zamanı <TAB> kaynak <TAB> özgün log
manifests/  Her gün için: .json (dosya özetleri), .json.sig (ECDSA P-256 / SHA-256 imza), .json.tsr (RFC 3161 damga)
signing.crt İmzayı doğrulayan sertifika

Bağımsız doğrulama (OpenSSL, GUN = 2026-01-31 gibi):
  openssl x509 -in signing.crt -pubkey -noout > pub.pem
  openssl dgst -sha256 -verify pub.pem -signature manifests/GUN.json.sig manifests/GUN.json
  openssl ts -verify -data manifests/GUN.json.sig -in manifests/GUN.json.tsr -CAfile KOK.pem
Ardından raw/ altındaki dosyaların SHA-256 özetlerini manifestteki "sha256" değerleriyle karşılaştırın.
"""


def export_days(cfg, days, target, streams=None, progress=None):
    """Seçilen günleri imza ve damgalarıyla tek pakete koyar; kopyalarken özetleri yeniden doğrular."""
    days, target = sorted(set(days)), Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(f"{target}.part")
    plan, missing = [], []
    for d in days:
        date.fromisoformat(d)
        m = read_json(cfg.manifests / f"{d}.json")
        if not m:
            raise ValueError(f"{d} henüz mühürlenmemiş ya da arşivde yok")
        for s in m["segments"]:
            if not streams or s["path"].split("/")[0] in streams:
                (plan if (cfg.raw / s["path"]).exists() else missing).append(s)
    total, done = sum(s["bytes"] for s in plan) or 1, 0
    if shutil.disk_usage(target.parent).free < total * 1.05 + (100 << 20):
        raise ValueError("Dışa aktarma için diskte yeterli boş alan yok")
    try:
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_STORED, allowZip64=True) as z:
            z.writestr("BENIOKU.txt", README)
            z.write(cfg.keys / "signing.crt", "signing.crt")
            z.writestr("package.json", json.dumps({
                "format": "tunalogger-package-v1", "created": now().isoformat(timespec="seconds"), "days": days,
                "streams": sorted(streams) if streams else None, "dhcp": [x["name"] for x in cfg.dhcp],
                "missing": [s["path"] for s in missing]}, ensure_ascii=False, indent=1))
            for d in days:
                for ext in ("", ".sig", ".tsr"):
                    if (p := cfg.manifests / f"{d}.json{ext}").exists():
                        z.write(p, f"manifests/{p.name}")
            for s in plan:
                h = hashlib.sha256()
                with open(cfg.raw / s["path"], "rb") as src, z.open("raw/" + s["path"], "w", force_zip64=True) as out:
                    while chunk := src.read(1 << 20):
                        h.update(chunk)
                        out.write(chunk)
                        done += len(chunk)
                        if progress:
                            progress(done / total)
                if h.hexdigest() != s["sha256"]:
                    raise ValueError(f"{s['path']} manifestteki özetle uyuşmuyor, dışa aktarma durduruldu")
        replace(tmp, target)
    finally:
        if tmp.exists():
            try_unlink(tmp)
    return {"files": len(plan), "missing": len(missing), "bytes": target.stat().st_size}


def unpack(cfg, package, dest):
    """Paketi yalnızca beklenen adlarla açar ve doğrular. (package.json, gün sonuçları) döndürür."""
    dest = Path(dest)
    try:
        z = zipfile.ZipFile(package)
    except zipfile.BadZipFile:
        raise ValueError("Dosya geçerli bir paket (zip) değil") from None
    with z:
        if sum(i.file_size for i in z.infolist()) * 2 > shutil.disk_usage(dest).free:
            raise ValueError("İçe aktarma için diskte yeterli boş alan yok")
        if not {"package.json", "signing.crt"} <= set(z.namelist()) or z.getinfo("package.json").file_size > 10 << 20:
            raise ValueError("Bu dosya bir TunaLogger arşiv paketi değil")
        meta = json.loads(z.read("package.json"))
        if meta.get("format") != "tunalogger-package-v1":
            raise ValueError("Desteklenmeyen paket biçimi")
        for i in z.infolist():
            n = i.filename
            if not (n in ("signing.crt", "package.json", "BENIOKU.txt")
                    or re.fullmatch(r"manifests/\d{4}-\d\d-\d\d\.json(\.sig|\.tsr)?", n)
                    or (n.startswith("raw/") and SEG.fullmatch(n[4:]))):
                raise ValueError(f"Pakette beklenmeyen dosya: {n[:100]}")
            p = dest / n
            p.parent.mkdir(parents=True, exist_ok=True)
            with z.open(i) as src, open(p, "wb") as out:
                shutil.copyfileobj(src, out, 1 << 20)
    own, cert = load_cert(cfg.keys / "signing.crt"), load_cert(dest / "signing.crt")
    results, listed = [], set()
    for p in sorted((dest / "manifests").glob(f"{DAYS}.json")):
        m, r = verify_manifest(dest / "manifests", p.stem, cert, cfg.timestamp["ca_file"])
        if fingerprint(cert) != fingerprint(own):
            r["warnings"].append("Paket bu sunucunun anahtarıyla imzalanmamış")
        skipped = 0
        for s in (m or {}).get("segments", []):
            f = dest / "raw" / s["path"]
            if not SEG.fullmatch(s["path"]) or not f.exists():
                # Bilerek alınmamış akış ya da dışa aktarma anında süresi dolmuş parça
                stream_out = meta["streams"] and s["path"].split("/")[0] not in meta["streams"]
                if stream_out or s["path"] in meta["missing"]:
                    skipped += 1
                else:
                    r["errors"].append(f"{s['path']}: pakette yok")
                continue
            listed.add(f)
            if sha_file(f) != s["sha256"]:
                r["errors"].append(f"{s['path']}: içerik değişmiş")
        if skipped:
            r["warnings"].append(f"{skipped} parça dışa aktarılırken pakete alınmamış")
        results.append(r)
    extra = [f for f in (dest / "raw").rglob("*.gz") if f not in listed]
    if extra:
        raise ValueError(f"{len(extra)} dosya hiçbir manifestte yok, paket reddedildi")
    return meta, results
