# TunaLogger: kurulum ve 5651 kılavuzu

Bu belge teknik bir değerlendirmedir, hukuki görüş değildir. Uyum kararını hukuk danışmanınıza onaylatın.

## 1. 5651 için ne saklanmalı?

Çalışanlarına internet veren şirket, Kanun m.2'deki "toplu kullanım sağlayıcı" tanımına girer. 11.04.2017 tarihli, 30035 sayılı
İnternet Toplu Kullanım Sağlayıcıları Hakkında Yönetmelik m.4 bu sağlayıcılardan iki şey ister: içerik filtreleme ve
**erişim kayıtlarının 2 yıl saklanması**. Erişim kaydı m.3'te tanımlıdır:

| İstenen bilgi | Nereden geliyor |
|---|---|
| Dağıtılan iç IP, kullanıma başlama ve bitiş zamanı | FortiGate trafik logu + DHCP kayıtları (Windows ve FortiGate) |
| IP'yi kullanan cihazın MAC adresi | DHCP kayıtları, yoksa FortiGate `srcmac` |
| Hedef IP adresi | FortiGate trafik logu |
| NAT sonrası gerçek IP ve port | FortiGate trafik logu (`transip`, `transport`) |

- Kayıtların bütünlüğünü doğrulayan değerin **günlük** üretilmesi m.5'te yalnızca *ticari* sağlayıcılardan (internet kafe gibi) istenir.
  Yönetmelikte "zaman damgası" ya da "hash" sözcüğü geçmez. TunaLogger yine de ikisini üretir, çünkü delil değerini bunlar sağlar.
- Misafir Wi-Fi gibi kamuya açık bir ağınız varsa m.4/1-c ayrıca SMS veya benzeri yöntemle kullanıcı tanımlama ister. Hotspot bölümü bunu yapar:
  telefon, ad, MAC ve IP eşlemesi aynı imzalı arşive yazılır.
- Kanun, 2026'da 7590 sayılı Kanunla değişti. İncelenen konsolide metinde m.7/2'de (kayıt tutma) değişiklik işareti görülmedi; 7590'ın
  tam metni okunamadı, hukukçunuza sorun.

## 2. Sık yapılan hatalar: sizde de var mı?

1. **Yalnızca FortiGate logunu saklamak yetmez.** Arada L3 switch varsa FortiGate istemcinin değil switch'in MAC adresini görür. MAC için DHCP günlüğü şarttır.
2. **Windows DHCP günlüğü kendini siler.** Dosyalar haftanın günüyle adlandırılır ve 7 gün sonra üzerine yazılır. Bugüne dek ayrıca
   toplamadıysanız geçmiş IP-MAC eşlemeniz büyük olasılıkla yoktur. Toplam boyut varsayılan 70 MB'a ulaşınca da kayıt durabilir.
3. **Kurallarda "Security Events" seçiliyse normal trafik loglanmaz.** İnternete çıkan her kuralda *Log Allowed Traffic: All Sessions* gerekir.
4. **Sabit IP'li cihazlar DHCP günlüğünde görünmez.** DHCP rezervasyonuna geçirin ya da tarihli bir IP-MAC-kişi listesi tutun.
5. **Saat farkı kaydı değersizleştirir.** Üç FortiGate, DHCP sunucusu ve TunaLogger aynı NTP kaynağını kullanmalı. TunaLogger 2 dakikayı aşan farkta uyarır.
6. **Yalnızca kendi anahtarınızla imzalamak zayıf delildir.** Anahtara sahip kişi geçmişi yeniden imzalayabilir. Bağımsız zaman damgası bunu önler.
7. **FortiLogger arşivini silmeyin.** Eski kayıtlar kendi 2 yılları dolana kadar, imzalarıyla ve okunabilir halde kalmalı. TunaLogger bunları devralmaz.
8. **Dışa aktarıp sunucudan silmek yerine ikisini de tutun.** Yönetmelik kaydın "kendi sistemlerinde" saklanmasını ister. Dışa aktarma yedektir.
9. **Her şeyi 2 yıl saklamak KVKK riski doğurur.** Ziyaret edilen web adresleri 5651'in istediği kayıtlar arasında değildir. TunaLogger bunları ayrı tutar ve
   180 günde siler (`utm_days`). Çalışan aydınlatma metninizde internet kayıtlarının tutulduğu yazmalı, panele erişim sınırlı olmalı.

## 3. Sunucu

Ayrı bir sanal sunucu önerilir; DHCP ya da etki alanı sunucusuna kurmayın. Kişisel veri ve delil aynı yerde durur, erişimi ayrı yönetilmelidir.

| Günlük log sayısı | vCPU | RAM | Veri diski (2 yıl) |
|---|---|---|---|
| 1 milyona kadar | 2 | 8 GB | 150 GB |
| 5 milyon | 4 | 8 GB | 600 GB |
| 10 milyon | 4–6 | 16 GB | 1,2 TB |

- İşletim sistemi: **Ubuntu Server 26.04 LTS** (önerilen, lisans ücreti yok), sistem diski 40 GB. Windows Server 2019+ da desteklenir, sistem diski 80 GB.
- Veri diskini SSD seçin, ayrı tutun ve LVM kullanın; sonradan büyütmek kolay olur.
- Ubuntu güncellemelerini açık tutun (`unattended-upgrades`). Sunucunun bakımı artık sizdedir.
- Disk değerleri log başına 150 bayt varsayar (sıkıştırılmış arşiv + dizin) ve pay içerir. Sentetik testte log başına yaklaşık 75 bayt ölçüldü; gerçek loglar daha az sıkışır.
- Günlük sayınızı bilmiyorsanız 100 kullanıcı için kabaca 1–2 milyon varsayın, ilk haftadan sonra **Arşiv** sayfasındaki "Satır" ve "Boyut" sütunlarından düzeltin.
- Sanal sunucunun günlük yedeğini alın. `keys` klasörünün bir kopyasını ayrıca, kilitli bir yerde saklayın.

## 4. Kurulum

### Ubuntu (önerilen)

1. Ubuntu Server 26.04 LTS'yi kurun. Kurulumda *OpenSSH server* seçili olsun. Veri diskini `/srv/tunalogger` altına bağlayın (`/etc/fstab` içinde de tanımlı olmalı).
2. `sudo apt install -y git && git clone https://github.com/goredhell/TunaLogger.git && cd TunaLogger` ile indirin. `cp config.example.toml config.toml` deyip dosyayı düzenleyin: üç firewall'un IP'si ve DC'nin adı.
3. Klasörün içinde (adresleri kendinize göre değiştirin; hotspot yoksa `--guest-from` yazmayın):

   ```bash
   sudo bash install.sh --names tunalogger.firma.local,10.0.0.50 --panel-from 10.0.0.0/24 --agent-from 10.0.0.10 --guest-from 172.16.0.0/24
   sudo ufw allow OpenSSH
   sudo ufw enable
   ```

Betik super admin (`admin`) için parola ister, düşük yetkili `tunalogger` hesabını ve systemd servisini oluşturur, UDP alım tamponunu 64 MB'a çıkarır.
Saat eşitlemesi için `timedatectl` çıktısında *System clock synchronized: yes* görünmeli; Ubuntu'yu FortiGate'lerle aynı NTP kaynağına yönlendirin.

| İş | Komut |
|---|---|
| Durum | `systemctl status tunalogger` |
| Günlük | `journalctl -u tunalogger -f` |
| Ayar değişikliği | `sudo nano /opt/tunalogger/config.toml`, sonra `sudo systemctl restart tunalogger` |
| Super admin parolasını sıfırlama | `cd /opt/tunalogger && sudo -u tunalogger venv/bin/python -m tunalogger -c config.toml user admin` |
| Arşivi doğrulama | `cd /opt/tunalogger && sudo -u tunalogger venv/bin/python -m tunalogger -c config.toml verify` |

`install.sh` yeniden çalıştırılırsa `/opt/tunalogger/config.toml` dosyasının üzerine klasördeki `config.toml` yazılır; değişiklikleri orada da yapın.

### Windows Server (alternatif)

1. Sunucuya python.org'dan 64-bit **Python 3.13** kurun, *Install for all users* seçili olsun.
2. Bu klasörü sunucuya kopyalayın. `config.example.toml` dosyasını `config.toml` adıyla çoğaltıp veri diski, firewall IP'lerini ve DC adını yazın.
3. Yönetici PowerShell'de, bu klasörün içinde:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -ServerNames tunalogger.firma.local,10.0.0.50 -PanelFrom 10.0.0.0/24
```

Betik sizden super admin için parola ister. DC ve misafir ağları için `-AgentFrom` ve `-GuestFrom` ekleyin. TunaLogger zamanlanmış görev olarak, düşük yetkili NETWORK SERVICE hesabıyla açılışta başlar.
Tarayıcı uyarısını kaldırmak için `keys\server.crt` dosyasını yönetici bilgisayarlarına güvenilen kök olarak ekleyin.

### DHCP: Windows ve FortiGate birlikte

**FortiGate'in dağıttığı IP'ler** için ek iş yok: DHCP kayıtları syslog içinde gelir (log no 26001 ve 26002) ve yalnızca o FortiGate'in trafiğiyle eşleştirilir;
şubelerde aynı IP aralığı kullanılsa da karışmaz.

**Windows DHCP** için DC'ye küçük bir ajan kurulur. DC'nin parolasını TunaLogger'a vermeniz, klasör paylaşmanız ya da DC'de port açmanız gerekmez.

1. `config.toml` içinde `[[dhcp]] name = "DC1"` olsun (`path` satırı olmadan).
2. Panelde **Ayarlar > DHCP ajanı > Anahtar üret** deyip anahtarı kopyalayın.
3. `dc-agent\tunalogger-dhcp-agent.ps1` ile TunaLogger'ın `server.crt` dosyasını DC'ye kopyalayın. Yönetici PowerShell'de:

```powershell
powershell -ExecutionPolicy Bypass -File .\tunalogger-dhcp-agent.ps1 -Install -Server https://tunalogger.firma.local:8443 -Name DC1 -Certificate .\server.crt
```

Ajan zamanlanmış görev olarak, SYSTEM hesabıyla dakikada bir çalışır; DHCP günlüğünü yalnızca okur ve yalnızca `server.crt` sertifikasına bağlanır.
TunaLogger kapalıyken kayıt kaybolmaz, 7 gün içinde bağlantı gelince kaldığı yerden sürer. 15 dakika ses çıkmazsa kritik uyarı gelir.
Betik denetim günlüğünün kapalı ya da boyut sınırının düşük olduğunu görürse uyarır. Kaldırmak için aynı betiği `-Uninstall` ile çalıştırın.

Ajan istemiyorsanız günlük klasörünü salt okunur paylaşıp `path` yazabilirsiniz; TunaLogger klasörü kendisi okur.

### FortiGate (üç cihazda da, FortiOS 7.4.14)

FortiLogger çalışmaya devam ederken ikinci hedef olarak ekleyin (`syslogd2`), birkaç gün karşılaştırdıktan sonra eskisini kapatın:

```
config log syslogd2 setting
    set status enable
    set server "10.0.0.50"
    set mode udp
    set port 514
    set format default
end
config log syslogd2 filter
    set severity information
    set forward-traffic enable
end
config firewall policy
    edit <internete çıkan her kural>
        set logtraffic all
    next
end
```

- Şubeler VPN üzerinden gönderiyorsa `set source-ip <config.toml'daki IP>` ekleyin.
- UDP'de ağ kesintisinde log kaybolur ve içerik şifresiz gider. Şubelerde TLS önerilir: `server.crt` dosyasını *System > Certificates > Import > CA Certificate* ile yükleyin,
  sonra `set mode reliable`, `set port 6514`, `set enc-algorithm high`.
- Komutlar FortiOS 7.4 içindir; sürüm yükseltirseniz adları yeniden denetleyin.

### Canlı panel

Loglar tek başına yeter: FortiGate CPU, bellek, oturum ve bant genişliğini belirli aralıklarla loglar. Varsayılan 5 dakikadır, 1 dakikaya indirin:

```
config system global
    set sys-perf-log-interval 1
end
```

Değerlerin 5 saniyede bir yenilenmesi için salt okunur API anahtarı tanımlayın (isteğe bağlı):

```
config system accprofile
    edit "tunalogger-okuma"
        set sysgrp read
        set netgrp read
        set ftviewgrp read
    next
end
```

1. FortiGate'te *System > Administrators > Create New > REST API Admin*: profil `tunalogger-okuma`, *Trusted Hosts* yalnızca TunaLogger sunucusunun IP'si.
2. Panelde **Ayarlar > FortiGate canlı bağlantısı**: yönetim adresi ve anahtar. Gösterilen sertifika parmak izini FortiGate'teki ile karşılaştırıp onaylayın.

API yanıt vermezse panel bunu yazar ve loglardan ürettiği değerlere döner. Web siteleri listesi her zaman loglardan gelir; web filtresi *Monitor* ya da *Block* olmalı, *Allow* log üretmez.

### E-posta, günlük rapor ve uyarılar

**Ayarlar > E-posta** bölümünü doldurup *Deneme gönder* ile sınayın. Microsoft 365 ve Google, SMTP için çoğunlukla uygulama parolası ya da aktarım (relay) izni ister.

- Günlük rapor seçtiğiniz saatte bir önceki günü özetler: trafik, firewall durumu, en çok kullananlar, VPN, hotspot, arşiv imzası, açık uyarılar.
- Kritik uyarı bir kez, giderilince de bir kez gelir. Örnekler: firewall 15 dakikadır log göndermiyor, trafik logu yok, DHCP ajanı susmuş, disk doluyor, UDP kaybı, SMS gönderilemiyor, imza ya da damga alınamıyor.
- **TunaLogger sunucusu tamamen kapanırsa uyarı gönderemez.** Sabah raporunun gelmemesi bunun işaretidir; varsa sunucuyu ayrı bir izleme aracına da ekleyin.

### Yönetici hesapları

Tek bir super admin vardır. **Ayarlar > Yönetici hesapları** bölümünde admin ekler, her bölüm için yetkiyi açıp kapatırsınız. Değişiklik açık oturumlara da hemen uygulanır.
Ayarlar sayfası yalnızca super admine açıktır. *5651 sorgusu*, *Web ve tehdit* ve *Arşivi dışa aktarma* kişisel veri açısından en hassas yetkilerdir, az kişiye verin.

### Hotspot: SMS doğrulaması (Zyxel AP, FortiOS 7.4.14)

Akış: misafir Wi-Fi'ye bağlanır → FortiGate'in misafir arayüzü TunaLogger portalına yönlendirir → ad ve telefon → Posta Güvercini ile SMS kodu →
FortiGate oturumu açar (RADIUS). Zyxel yalnızca kablosuz yayını taşır, doğrulamaya karışmaz. Trafik loglarında kullanıcı adı olarak telefon numarası görünür.

Örnekte misafir ağı VLAN 50, `172.16.50.0/24`, TunaLogger `10.0.0.50`. Kendi değerlerinizi yazın.

**1. Zyxel (AP ya da Nebula / NXC denetleyicisi)**

- Misafir SSID'sini VLAN 50'ye bağlayın; AP'nin bağlı olduğu switch portlarında VLAN 50 *tagged* olsun.
- AP köprü (bridge) kipinde çalışsın. **AP'de NAT ya da AP'nin kendi DHCP'si açıksa kapatın:** açık kalırsa FortiGate bütün misafirleri tek IP ve tek MAC olarak görür; ilk doğrulanan misafir
  herkese internet açar ve 5651 kaydı kişiyi ayırt edemez.
- Zyxel'in kendi captive portal / web kimlik doğrulamasını kapatın. WPA2/WPA3 parolası koyun.
- *Layer-2 isolation* (misafirlerin birbirini görmemesi) açılabilir; FortiGate'in VLAN 50 arayüzünün MAC adresini izin listesine ekleyin.

**2. TunaLogger**

- `config.toml`: `[hotspot] enabled = true`; kurulum betiğini `--guest-from 172.16.50.0/24` ile yeniden çalıştırın (birden çok ağ varsa virgülle).
- **Ayarlar > Hotspot**: firma adı; *FortiGate misafir adresleri* `172.16.50.1`; en az 16 karakterlik RADIUS anahtarı; Posta Güvercini kullanıcı adı ve parolası. *Deneme SMS'i gönder* ile sınayın.
  TunaLogger, Posta Güvercini'nin **OTP** servisini kullanır (`otpsms.postaguvercini.com`); hesabınızda bu servisin açık olduğunu sorun.

**3. FortiGate: RADIUS ve grup**

```
config user radius
    edit "TunaLogger"
        set server "10.0.0.50"
        set secret <paneldeki RADIUS anahtarı>
        set auth-type pap
        set source-ip "<config.toml'daki firewall IP'si>"
    next
end
config user group
    edit "Misafir"
        set member "TunaLogger"
        set authtimeout 720
        config match
            edit 1
                set server-name "TunaLogger"
                set group-name "Misafir"
            next
        end
    next
end
```

**4. FortiGate: misafir arayüzü ve DHCP**

```
config system interface
    edit "misafir"
        set vdom "root"
        set interface "<AP'lerin bağlı olduğu port>"
        set vlanid 50
        set ip 172.16.50.1 255.255.255.0
        set device-identification enable
        set security-mode captive-portal
        set security-external-web "http://10.0.0.50:8080/"
        set security-groups "Misafir"
    next
end
config system dhcp server
    edit 0
        set interface "misafir"
        set default-gateway 172.16.50.1
        set netmask 255.255.255.0
        set dns-service default
        set lease-time 43200
        config ip-range
            edit 1
                set start-ip 172.16.50.20
                set end-ip 172.16.50.250
            next
        end
    next
end
```

Misafir arayüzünüz zaten varsa yalnızca `device-identification` ve `security-*` satırlarını ekleyin. Misafir DHCP'si FortiGate'te kalsın: IP–MAC eşlemesi kendiliğinden TunaLogger'a gelir.

**5. FortiGate: kurallar (sıra önemli)**

```
config firewall address
    edit "TunaLogger"
        set subnet 10.0.0.50 255.255.255.255
    next
end
config firewall service custom
    edit "TunaLogger-portal"
        set tcp-portrange 8080
    next
end
config firewall policy
    edit 0
        set name "Misafir-portal"
        set srcintf "misafir"
        set dstintf "<TunaLogger'ın bulunduğu arayüz>"
        set srcaddr "all"
        set dstaddr "TunaLogger"
        set action accept
        set schedule "always"
        set service "TunaLogger-portal"
        set captive-portal-exempt enable
        set logtraffic all
    next
    edit 0
        set name "Misafir-DNS"
        set srcintf "misafir"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "DNS"
        set captive-portal-exempt enable
        set nat enable
        set logtraffic all
    next
    edit 0
        set name "Misafir-internet"
        set srcintf "misafir"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set groups "Misafir"
        set action accept
        set schedule "always"
        set service "ALL"
        set nat enable
        set logtraffic all
        set utm-status enable
        set ssl-ssh-profile "certificate-inspection"
        set webfilter-profile "<içerik filtresi profiliniz>"
    next
end
```

DNS sunucunuz iç ağdaysa *Misafir-DNS* kuralının hedefini ona göre değiştirin. Portal kuralında NAT **açmayın**. Misafir ağından iç ağa başka erişim vermeyin.

**6. Sınama**

1. *User & Authentication > RADIUS Servers > TunaLogger > Test Connectivity* ya da CLI'de `diagnose test authserver radius TunaLogger pap deneme deneme`: kullanıcının **reddedilmesi doğrudur**
   (yalnızca SMS ile üretilen tek kullanımlık parola geçerlidir). Zaman aşımı alıyorsanız RADIUS anahtarını, `source-ip` değerini ve 1812/UDP erişimini denetleyin.
2. Telefonla bağlanın. Portal "Bu sayfa misafir ağına bağlandığınızda açılır" diyorsa *FortiGate misafir adresleri* yanlıştır; doğru adres `logs/hotspot.log` içinde yazar.
3. Doğrulamadan sonra `diagnose firewall auth list` telefon numarasını, paneldeki **Hotspot** sayfası ad ve numarayı, **DHCP** sayfası aynı IP'nin MAC adresini göstermelidir.

Şubelerde de misafir ağı varsa aynı adımları orada yineleyin, her FortiGate'in misafir adresini panele ekleyin ve farklı bir alt ağ kullanın. Şube misafirlerinin portala (8080) VPN tüneli
üzerinden ulaşması gerekir: kural, rota ve phase2 seçicilerine misafir alt ağını ekleyin. Merkez bağlantısı koparsa şubede yeni misafir giriş yapamaz.

- `authtimeout` (dakika) varsayılan olarak boşta kalma süresidir; kısa kalırsa misafir yeniden doğrulama ister. Aynı tarayıcı, oturum süresi dolmadan döndüğünde SMS istenmez.
- Portal HTTP çalışırsa açık Wi-Fi'de telefon ve kod şifresiz gider. Misafir SSID'sine WPA2/WPA3 parolası koyun ya da portala genel bir otoriteden alınmış sertifika verin (`cert`, `key`); bu durumda
  FortiGate tarafında da HTTPS kimlik doğrulama ve geçerli sertifika gerekir.
- Yalnızca Türkiye cep numaraları kabul edilir. Yabancı misafirler için başka bir yöntem belirleyin.
- Misafirin onayladığı metin taslaktır; KVKK aydınlatma metninizi hukukçunuz onaylasın.
- Mevcut hotspot'unuzu kapatmadan önce ayrı bir deneme SSID'siyle sınayın. Eski sistemin kayıtlarını 2 yıl dolana kadar saklayın.

### Zaman damgası

TunaLogger her gün, bir önceki günün imza dosyasına tek damga alır: yılda 365. Dışarıya yalnızca 32 baytlık özet gider, log gitmez.
Damga alınamazsa 15 dakikada bir yeniden denenir ve uyarı verilir; bekleyen geçmiş günler hesap açılınca sırayla damgalanır.

**TÜBİTAK Kamu SM**

1. [zdportal.kamusm.gov.tr](https://zdportal.kamusm.gov.tr/) adresinden *kurumsal* başvuru yapıp kontör siparişi verin. En küçük paket 10.000 kontördür.
2. Verilen müşteri numarası ve parolayı `config.toml` dosyasına yazın:

```
[timestamp]
provider = "kamusm"
url = "http://zd.kamusm.gov.tr"
username = "<müşteri no>"
password = "<zaman damgası parolası>"
ca_file = "/opt/tunalogger/kamusm-kok.crt"
```

3. Kök sertifikayı [sertifikalar.kamusm.gov.tr](https://sertifikalar.kamusm.gov.tr) adresinden indirip `ca_file` yoluna koyun. Hangi kökün zaman damgası için kullanıldığını Kamu SM'ye sorun.
   Gerekirse alt kökü de PEM olarak aynı dosyaya ekleyin.
4. Kurulum komutunu yeniden çalıştırın, ardından deneyin (bir kontör harcar):

```
cd /opt/tunalogger && sudo -u tunalogger venv/bin/python -m tunalogger -c config.toml stamp-test
```

- Sunucu HTTP kullanır; parola açık gitmez ama dinleyen biri tahmin denemesi yapabilir. Bu hesapta uzun, başka yerde kullanılmayan bir parola seçin.
- Satın almadan denemek için Kamu SM'den test hesabı isteyin (`bilgi@kamusm.gov.tr`). `/opt/tunalogger/config.toml` dosyasını `deneme.toml` adıyla kopyalayın, test hesabını ve
  `url = "http://tzd.kamusm.gov.tr"` adresini **yalnızca kopyaya** yazıp `-c deneme.toml stamp-test` ile çalıştırın. Asıl dosyaya yazarsanız arşiviniz 5070 kapsamında geçersiz test damgaları alır.
- Bağlantı biçimi, açık kaynaklı Kamu SM istemcilerinden alınmıştır; gerçek sunucuyla henüz denenmedi.

**Başka sağlayıcı:** `provider` boş kalsın; RFC 3161 adresini `url`, varsa HTTP Basic bilgilerini `username` ve `password` alanına yazın. Sağlayıcı kendi istemcisini istiyorsa `command` kullanın.
Delil değeri için 5070 sayılı Kanun kapsamındaki bir elektronik sertifika hizmet sağlayıcısı seçin.

## 5. Günlük kullanım

- **Canlı panel:** Firewall seçin; CPU, bellek, bant genişliği ve oturum grafikleri ile o anda en çok kullanan uygulama, site, kaynak, hedef ve ülkeler. *İncele* ilgili kayıtları açar.
- **5651 sorgusu:** Savcılık ya da kolluk talebindeki gerçek IP, port ve saati girin. O anda açık oturumu iç IP, MAC, cihaz ve kullanıcıyla verir.
- **Arşiv > Dışa aktar:** Gün seçin ya da aralık ekleyin. Paket ham logları, imzaları ve damgaları içerir; TunaLogger olmadan da doğrulanabilir (içindeki BENIOKU.txt).
- **Arşiv > Geçici içe aktarma:** Paketi yükleyin, *Doğrula ve aç* deyin, sonra *İncele*. Canlı veriye karışmaz, seçtiğiniz süre sonunda silinir.
- **Otomatik kopya:** `[backup] dir` ile her günün paketi NAS'a da yazılır. Ubuntu'da NAS paylaşımını `/etc/fstab` ile bağlayın (`cifs`, `uid=tunalogger,gid=tunalogger,credentials=...`) ve `install.sh`'i bundan sonra yeniden çalıştırın. Windows'ta paylaşıma bilgisayar hesabı için yazma izni verin.
- Haftada bir **Genel bakış**'taki uyarılara bakın ya da e-posta uyarılarını açın. Ayda bir son günleri *Seçilenleri doğrula* ile denetleyin.
- Paneldeki girişler, aramalar ve indirmeler de kayda alınır ve aynı imzalı arşive girer (`_denetim`).

Windows'ta tüm arşivi komut satırından doğrulama (yönetici PowerShell, `C:\Program Files\TunaLogger` içinde):

```powershell
.\venv\Scripts\python.exe -m tunalogger -c config.toml verify
```

## 6. Bilinen sınırlar

- Yalnızca IPv4 DHCP kayıtları ayrıştırılır.
- FortiGate API'sinin canlı liste alanları sürüme göre değişir. Tanınmayan yanıtta panel alan adlarını gösterir ve loglara döner.
- Kullanıcı adının görünmesi için FortiGate'in kullanıcıyı tanıması gerekir (FSSO, captive portal veya VPN). Aksi halde kayıt cihaz/IP düzeyinde kalır.
- Panel "Son 30 gün" sorgularında yüksek log hacminde yavaşlayabilir; CSV 1 milyon satırla sınırlıdır ve aşılırsa eksik dosya vermek yerine durur.
- Tek sunucudur, yedekli çalışmaz. Sunucu kapalıyken UDP ile gönderilen loglar kaybolur.
