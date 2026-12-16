# TunaLogger

FortiGate güvenlik duvarları için kendi sunucunuzda çalışan log toplama, 5651 arşivi, raporlama ve SMS doğrulamalı misafir interneti uygulaması.

> TunaLogger bağımsız bir projedir. Fortinet, FortiLogger, Zyxel veya Posta Güvercini ile bağlantısı yoktur; adlar ilgili sahiplerine aittir.

## Özellikler

- **Log toplama:** Birden çok FortiGate'ten UDP, TCP ve TLS syslog. Tanımsız kaynak reddedilir.
- **5651 arşivi:** Saatlik ham kayıtlar, günlük imzalı özet zinciri, isteğe bağlı RFC 3161 zaman damgası, 2 yıl saklama, gerçek IP ve port ile geriye dönük sorgu.
- **DHCP:** Windows DHCP (DC üzerindeki küçük ajanla) ve FortiGate DHCP kayıtları birlikte; IP–MAC eşlemesi.
- **Canlı panel:** CPU, bellek, bant genişliği, oturum; en çok kullanan uygulama, site, kaynak, hedef ve ülkeler.
- **Raporlar:** Kullanıcı, VPN, trafik, web, yönetici olayları; CSV ve yazdırma.
- **Dışa ve geçici içe aktarma:** Seçilen günler doğrulanabilir paket olarak alınır, sonra incelemek için geri açılır.
- **Hotspot:** SMS doğrulaması (Posta Güvercini OTP) ve FortiGate için yerleşik RADIUS.
- **E-posta:** Günlük özet rapor ve kritik uyarılar.
- **Yetkiler:** Tek super admin; adminlerin erişimi bölüm bölüm açılıp kapatılır.

## Kurulum

Hedef: Ubuntu Server 26.04 LTS. Windows Server da desteklenir (`install.ps1`).

```bash
git clone https://github.com/goredhell/TunaLogger.git
cd TunaLogger
cp config.example.toml config.toml
nano config.toml   # log yolu, firewall'lar ve varsa DC'ler
```

**Windows DHCP çalışan DC yoksa** `config.toml` içindeki `[[dhcp]]` bloğunu silin ve:

```bash
sudo bash install.sh --names tunalogger.firma.local,10.0.0.50 --panel-from 10.0.0.0/24
```

**DC varsa** her biri için bir `[[dhcp]]` bloğu yazın ve DC'lerin IP'lerini `--agent-from` ile verin:

```bash
sudo bash install.sh --names tunalogger.firma.local,10.0.0.50 --panel-from 10.0.0.0/24 --agent-from 10.0.0.10,10.0.0.11
```

Ardından her DC'ye ajanı kurun: **[DC'ye DHCP ajanı kurulumu](KURULUM.md#dcye-dhcp-ajanı-kurulumu)**

Veri diski, sunucu boyutlandırma, FortiGate komutları, hotspot ve 5651 notları: **[KURULUM.md](KURULUM.md)**

`config.toml` parola ve iç ağ bilgisi içerebilir; `.gitignore` içindedir, depoya eklemeyin.

## Durum

Otomatik testler Windows ve Linux'ta, taklit FortiGate, SMS ve SMTP servisleriyle çalışır. Gerçek cihazlarla henüz doğrulanmadı; üretime almadan önce mevcut sisteminizle yan yana deneyin.

```bash
pip install -r requirements.txt
python -m unittest discover tests
```

Bu proje hukuki görüş yerine geçmez. 5651 ve KVKK uyumunu hukuk danışmanınıza onaylatın.
