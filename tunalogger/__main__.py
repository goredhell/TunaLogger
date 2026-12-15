"""Komut satırı: python -m tunalogger -c config.toml <komut>"""
import argparse
import getpass
import multiprocessing as mp
import sys

from . import archive
from .common import Config
from .service import run


def main():
    for s in (sys.stdout, sys.stderr):
        if s:
            s.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser(prog="tunalogger")
    ap.add_argument("-c", "--config", default="config.toml")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run", help="Servisi başlat")
    p = sub.add_parser("init", help="Anahtar ve sertifikaları oluştur")
    p.add_argument("names", nargs="+", help="Sunucunun DNS adı ve IP adresleri")
    p = sub.add_parser("user", help="Super admin hesabını oluştur ya da parolasını sıfırla")
    p.add_argument("name")
    p = sub.add_parser("verify", help="Arşivi doğrula")
    p.add_argument("days", nargs="*", help="YYYY-AA-GG; boşsa tümü")
    p = sub.add_parser("export", help="Günleri paketle")
    p.add_argument("target")
    p.add_argument("days", nargs="+")
    a = ap.parse_args()
    cfg = Config(a.config)
    if a.cmd == "run":
        run(cfg)
    elif a.cmd == "init":
        archive.init_keys(cfg, a.names)
        print("Anahtarlar:", cfg.keys)
    elif a.cmd == "user":
        from .settings import UserError, set_account
        pw = getpass.getpass(f"{a.name} için yeni parola (en az 10 karakter): ")
        if pw != getpass.getpass("Tekrar: "):
            sys.exit("Parolalar aynı değil")
        try:
            set_account(cfg, a.name, pw, make_super=True)
        except UserError as e:
            sys.exit(str(e))
        print("Kaydedildi")
    elif a.cmd == "verify":
        bad = 0
        for d in a.days or archive.manifest_days(cfg):
            r = archive.verify_day(cfg, d)
            bad += bool(r["errors"])
            t = r["stamp"]["time"] if r["stamp"] else "damga yok"
            print(d, "HATA " if r["errors"] else "TAMAM", f"{r['segments']} parça, {r['lines']} satır, {t}")
            for x in r["errors"]:
                print("   HATA:", x)
            for x in r["warnings"]:
                print("   uyarı:", x)
        sys.exit(1 if bad else 0)
    elif a.cmd == "export":
        print(archive.export_days(cfg, a.days, a.target))


if __name__ == "__main__":
    mp.freeze_support()
    main()
