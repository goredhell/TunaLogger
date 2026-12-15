"""Panelden değiştirilen ayarlar (SMTP, rapor, SMS, hotspot, FortiGate API) ve yönetici hesapları."""
import copy
import hashlib
import hmac
import re
import secrets
import threading

from .common import read_json, write_json

TERMS = ("5651 sayılı Kanun gereği ad, telefon numarası, cihaz adresi (MAC), IP adresi ile bağlantı zamanı ve hedef adres kayıtlarınız "
         "2 yıl saklanır ve yalnızca yetkili makamların talebi halinde paylaşılır. İnternet erişimini hukuka uygun kullanmayı kabul edersiniz.")
DEFAULTS = {
    "smtp": {"host": "", "port": 587, "security": "starttls", "user": "", "password": "", "from": ""},
    "mail": {"alerts": True, "alert_to": [], "report": True, "report_to": [], "report_hour": 8},
    "sms": {"user": "", "password": "", "text": "{firma} misafir internet kodunuz: {kod}"},
    "hotspot": {"company": "", "terms": TERMS, "gateways": [], "radius_secret": "", "group": "Misafir", "session_hours": 12,
                "daily_per_phone": 5, "hourly_total": 200},
    "fortigates": {},   # ad -> {url, token, fingerprint, wan}
    "agents": {},       # DHCP sunucusu -> anahtarın SHA-256 özeti
}
SECRET = {("smtp", "password"), ("sms", "password"), ("hotspot", "radius_secret")}
LOCK = threading.Lock()


class UserError(Exception):
    pass


def load(cfg):
    out = copy.deepcopy(DEFAULTS)
    for k, v in (read_json(cfg.state / "settings.json", {}) or {}).items():
        if k in ("fortigates", "agents"):
            out[k] = v
        elif k in out:
            out[k] |= v
    return out


def public(s):
    """Gizli değerler panele asla geri gönderilmez; yalnızca 'tanımlı mı' bilgisi döner."""
    s = copy.deepcopy(s)
    for sec, key in SECRET:
        s[sec][key] = bool(s[sec][key])
    for f in s["fortigates"].values():
        f["token"] = bool(f.get("token"))
    s["agents"] = sorted(s["agents"])
    return s


def _mails(v):
    v = [x.strip() for x in v if x.strip()]
    if any(not re.fullmatch(r"[^@\s,<>]+@[^@\s,<>]+", x) for x in v):
        raise UserError("Geçersiz e-posta adresi")
    return v


def _int(v, lo, hi, name):
    try:
        v = int(v)
    except (TypeError, ValueError):
        raise UserError(f"{name} sayı olmalı") from None
    if not lo <= v <= hi:
        raise UserError(f"{name} {lo}–{hi} arasında olmalı")
    return v


def update(cfg, section, new):
    with LOCK:
        s = load(cfg)
        if section not in ("smtp", "mail", "sms", "hotspot"):
            raise UserError("Bilinmeyen ayar")
        cur = s[section]
        for k, v in new.items():
            if k not in cur:
                raise UserError(f"Bilinmeyen alan: {k}")
            if (section, k) in SECRET and v in ("", None, True, False):
                continue  # boş bırakılan gizli alan değişmez
            want = type(cur[k])
            if not (type(v) is want or (want is int and isinstance(v, str))) or (want is list and not all(isinstance(x, str) for x in v)):
                raise UserError(f"Geçersiz değer: {k}")
            cur[k] = v.strip() if isinstance(v, str) and k != "password" else v
        if section == "smtp":
            cur["port"] = _int(cur["port"], 1, 65535, "Port")
            if cur["security"] not in ("none", "starttls", "ssl"):
                raise UserError("Geçersiz güvenlik türü")
            if cur["host"] and not _mails([cur["from"]]):
                raise UserError("Gönderen adresi gerekli")
            if cur["user"] and cur["security"] == "none":
                raise UserError("Parola şifresiz bağlantıda gönderilmez; STARTTLS ya da SSL/TLS seçin")
        elif section == "mail":
            cur["alert_to"], cur["report_to"] = _mails(cur["alert_to"]), _mails(cur["report_to"])
            cur["report_hour"] = _int(cur["report_hour"], 1, 23, "Rapor saati")
        elif section == "sms":
            if "{kod}" not in cur["text"] or len(cur["text"]) > 140:
                raise UserError("SMS metni {kod} içermeli ve en fazla 140 karakter olmalı")
        else:
            cur["session_hours"] = _int(cur["session_hours"], 1, 168, "Oturum süresi")
            cur["daily_per_phone"] = _int(cur["daily_per_phone"], 1, 50, "Numara başına SMS")
            cur["hourly_total"] = _int(cur["hourly_total"], 1, 100000, "Saatlik SMS sınırı")
            cur["gateways"] = [x.strip().lower() for x in cur["gateways"] if x.strip()]
            if any(not re.fullmatch(r"[a-z0-9.-]+", x) for x in cur["gateways"]):
                raise UserError("FortiGate adresi yalnızca IP ya da ad olmalı (http:// ve port yazmayın)")
            if cur["radius_secret"] and len(cur["radius_secret"]) < 16:
                raise UserError("RADIUS anahtarı en az 16 karakter olmalı")
        write_json(cfg.state / "settings.json", s)


def set_fortigate(cfg, name, url=None, token=None, fingerprint=None, wan=None, delete=False):
    if name not in {f["name"] for f in cfg.firewalls}:
        raise UserError("Bu firewall config.toml içinde tanımlı değil")
    with LOCK:
        s = load(cfg)
        if delete:
            s["fortigates"].pop(name, None)
        else:
            f = s["fortigates"].setdefault(name, {"url": "", "token": "", "fingerprint": "", "wan": []})
            if url is not None:
                url = url.strip().rstrip("/")
                if not re.fullmatch(r"https://[A-Za-z0-9.-]+(:\d{1,5})?", url):
                    raise UserError("Adres https://10.0.0.1 ya da https://10.0.0.1:8443 biçiminde olmalı")
                if url != f["url"]:  # yeni adrese eski anahtar gönderilmesin
                    f.update(url=url, fingerprint="", token="")
            if token:
                f["token"] = token.strip()
            if fingerprint:
                f["fingerprint"] = fingerprint
            if wan is not None:
                f["wan"] = [x.strip() for x in wan if x.strip()]
        write_json(cfg.state / "settings.json", s)


def new_agent_token(cfg, name):
    if name not in {d["name"] for d in cfg.dhcp if not d.get("path")}:
        raise UserError("Bu ad config.toml içinde path'siz bir [[dhcp]] bloğu olarak tanımlı değil")
    tok = secrets.token_urlsafe(32)
    with LOCK:
        s = load(cfg)
        s["agents"][name] = hashlib.sha256(tok.encode()).hexdigest()
        write_json(cfg.state / "settings.json", s)
    return tok


def check_agent(cfg, name, token):
    want = load(cfg)["agents"].get(name, "")
    return bool(want) and hmac.compare_digest(want, hashlib.sha256(token.encode()).hexdigest())


# ---------- hesaplar ----------
PERMS = {
    "canli": "Canlı panel", "genel": "Genel bakış", "kullanicilar": "Kullanıcı raporları", "vpn": "VPN", "trafik": "Trafik",
    "web": "Web ve tehdit (ziyaret edilen siteler)", "olaylar": "Sistem olayları", "dhcp": "DHCP", "hotspot": "Hotspot kayıtları",
    "sorgu": "5651 sorgusu", "csv": "CSV indirme", "arsiv": "Arşivi görme ve doğrulama", "disa": "Arşivi dışa aktarma", "ice": "Geçici içe aktarma"}


def hash_pw(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    return salt.hex() + ":" + hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 15, r=8, p=1, maxmem=64 << 20).hex()


def check_pw(pw, stored):
    return hmac.compare_digest(hash_pw(pw, bytes.fromhex(stored.split(":")[0])), stored)


def accounts(cfg):
    return read_json(cfg.state / "accounts.json", {}) or {}


def set_account(cfg, name, pw=None, perms=None, enabled=None, delete=False, make_super=False):
    """Tek super admin vardır; diğer hesaplar yalnızca açılan yetkileri kullanır."""
    with LOCK:
        acc = accounts(cfg)
        if make_super and any(a["role"] == "super" for n, a in acc.items() if n != name):
            raise UserError("Zaten bir super admin var")
        if delete:
            if acc.get(name, {}).get("role") == "super":
                raise UserError("Super admin silinemez")
            acc.pop(name, None)
        else:
            if not re.fullmatch(r"[\w.@-]{2,64}", name):
                raise UserError("Geçersiz kullanıcı adı")
            a = acc.setdefault(name, {"role": "admin", "perms": [], "enabled": True, "hash": None})
            if make_super:
                a["role"], a["enabled"] = "super", True
            if pw is not None:
                if len(pw) < 10:
                    raise UserError("Parola en az 10 karakter olmalı")
                a["hash"], a["epoch"] = hash_pw(pw), secrets.token_hex(4)  # açık oturumlar da düşer
            if perms is not None:
                if not set(perms) <= set(PERMS):
                    raise UserError("Bilinmeyen yetki")
                a["perms"] = [p for p in PERMS if p in perms]
            if enabled is not None:
                if a["role"] == "super" and not enabled:
                    raise UserError("Super admin kapatılamaz")
                a["enabled"] = bool(enabled)
            if not a["hash"]:
                raise UserError("Yeni hesap için parola gerekli")
        write_json(cfg.state / "accounts.json", acc)
