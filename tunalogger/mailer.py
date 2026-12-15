"""E-posta gönderimi ve günlük özet raporu."""
import html
import smtplib
import ssl
from datetime import datetime, time, timedelta
from email.message import EmailMessage

from . import archive
from .queries import Query


def send(smtp, to, subject, text, html_body=None):
    if not smtp["host"] or not to:
        raise ValueError("SMTP sunucusu ya da alıcı tanımlı değil")
    m = EmailMessage()
    m["Subject"], m["From"], m["To"] = subject, smtp["from"], ", ".join(to)
    m.set_content(text)
    if html_body:
        m.add_alternative(html_body, subtype="html")
    ctx = ssl.create_default_context()
    if smtp["security"] == "ssl":
        s = smtplib.SMTP_SSL(smtp["host"], smtp["port"], timeout=20, context=ctx)
    else:
        s = smtplib.SMTP(smtp["host"], smtp["port"], timeout=20)
    with s:
        if smtp["security"] == "starttls":
            s.starttls(context=ctx)
        if smtp["user"]:
            s.login(smtp["user"], smtp["password"])
        s.send_message(m)


def size(v):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if v < 1024 or u == "TB":
            return f"{v:.1f} {u}".replace(".", ",") if u != "B" else f"{v} B"
        v /= 1024


def num(v):
    return f"{v:,}".replace(",", ".")


def daily_report(cfg, store, day, alerts, disk_free):
    """(konu, düz metin, html). Önceki günün özeti; kişi düzeyinde ayrıntı yalnızca ilk beş trafiktir."""
    a = datetime.combine(day, time())
    q = Query(store, cfg.index, a, a + timedelta(days=1) - timedelta(microseconds=1))
    d, v, hs = q.dashboard(), q.vpn(), q.hotspot_summary()
    k, iso = d["kpi"], day.isoformat()
    sealed, stamped = (cfg.manifests / f"{iso}.json").exists(), (cfg.manifests / f"{iso}.json.tsr").exists()
    users = [s for s in v["sessions"] if not s["site"]]
    got = {x["name"]: x for x in d["devices"]}
    sections = [
        ("Özet", [("İndirilen", size(k["rcvd"])), ("Gönderilen", size(k["sent"])), ("Oturum", num(k["sessions"])),
                  ("Engellenen bağlantı", num(k["blocked"])), ("Kaynak IP", num(k["ips"]))]),
        ("Firewall", [(f["name"], f"{size(got[f['name']]['bytes'])}, {num(got[f['name']]['sessions'])} oturum" if f["name"] in got else "TRAFİK LOGU YOK")
                      for f in cfg.firewalls]),
        ("En çok trafik", [(x["name"], size(x["bytes"])) for x in d["users"][:5]]),
        ("En çok kullanılan uygulamalar", [(x["name"], size(x["bytes"])) for x in d["apps"][:5]]),
        ("VPN", [("Kullanıcı oturumu", num(len(users))), ("Farklı kullanıcı", num(len({s["user"] for s in users}))),
                 ("Başarısız giriş", num(len(v["failures"])) + ("+" if len(v["failures"]) == 500 else ""))]),
        ("Hotspot", [("Doğrulanan misafir", num(hs["guests"])), ("Gönderilen SMS", num(hs["sms"]))]),
        ("5651 arşivi", [("İmza", "tamam" if sealed else "BEKLİYOR"),
                         ("Zaman damgası", "tamam" if stamped else "BEKLİYOR" if archive.tsa_enabled(cfg) else "tanımlı değil"),
                         ("Boş disk", size(disk_free))]),
        ("Açık uyarılar", [(x["level"].upper(), x["text"]) for x in alerts] or [("Yok", "Tüm kaynaklar çalışıyor")]),
    ]
    tr = day.strftime("%d.%m.%Y")
    text = f"TunaLogger günlük rapor, {tr}\n" + "".join(f"\n{t}\n" + "".join(f"  {a}: {b}\n" for a, b in rows) for t, rows in sections if rows)
    e = html.escape
    body = (f'<div style="font:14px Segoe UI,Arial,sans-serif;color:#191919;max-width:640px"><h2 style="font-size:18px">TunaLogger günlük rapor, {tr}</h2>'
            + "".join(f'<h3 style="font-size:14px;margin:18px 0 4px">{e(t)}</h3><table style="border-collapse:collapse;width:100%">'
                      + "".join(f'<tr><td style="padding:4px 12px 4px 0;border-bottom:1px solid #dfe4e9;color:#5d6670">{e(str(a))}</td>'
                                f'<td style="padding:4px 0;border-bottom:1px solid #dfe4e9">{e(str(b))}</td></tr>' for a, b in rows) + "</table>"
                      for t, rows in sections if rows) + "</div>")
    bad = sum(x["level"] == "kritik" for x in alerts)
    return f"TunaLogger günlük rapor {tr}" + (f" – {bad} kritik uyarı" if bad else ""), text, body
