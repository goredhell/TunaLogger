#!/usr/bin/env bash
# TunaLogger kurulumu (Ubuntu Server 26.04 LTS). config.toml hazırlandıktan sonra:
#   sudo bash install.sh --names tunalogger.firma.local,10.0.0.50 --panel-from 10.0.0.0/24 --agent-from 10.0.0.10 --guest-from 172.16.0.0/24
#   --agent-from: DHCP ajanı çalışan DC'ler, --guest-from: misafir ağları (ikisi de isteğe bağlı)
# Yeniden çalıştırmak güvenlidir: kodu günceller, verilere ve anahtarlara dokunmaz.
set -euo pipefail

names="" panel_from="" agent_from="" guest_from="" admin="admin"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --names) names="$2"; shift 2 ;;
    --panel-from) panel_from="$2"; shift 2 ;;
    --agent-from) agent_from="$2"; shift 2 ;;
    --guest-from) guest_from="$2"; shift 2 ;;
    --admin) admin="$2"; shift 2 ;;
    *) echo "Bilinmeyen seçenek: $1" >&2; exit 2 ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "sudo ile çalıştırın" >&2; exit 1; }
[[ -n "$names" && -n "$panel_from" ]] || { echo "--names ve --panel-from gerekli" >&2; exit 2; }
src="$(cd "$(dirname "$0")" && pwd)"
app=/opt/tunalogger
[[ -f "$src/config.toml" ]] || { echo "config.toml yok. config.example.toml dosyasını kopyalayıp düzenleyin." >&2; exit 1; }
[[ "$src" != "$app" ]] || { echo "Betiği $app dışındaki bir kopyadan çalıştırın" >&2; exit 1; }

apt-get update -q
apt-get install -y -q python3-venv cifs-utils ufw
python3 -c 'import sys; sys.exit(sys.version_info < (3, 11))' || { echo "Python 3.11+ gerekli (Ubuntu 26.04 kullanın)" >&2; exit 1; }

id tunalogger &>/dev/null || useradd --system --home-dir /nonexistent --shell /usr/sbin/nologin tunalogger
systemctl stop tunalogger 2>/dev/null || true

# Kod root'a aittir; servis hesabı kendi kodunu değiştiremez
install -d -m 755 "$app"
rm -rf "$app/tunalogger"
cp -r "$src/tunalogger" "$src/requirements.txt" "$app/"
chown -R root:root "$app/tunalogger" "$app/requirements.txt"
chmod -R u=rwX,go=rX "$app/tunalogger" "$app/requirements.txt"
install -m 640 -o root -g tunalogger "$src/config.toml" "$app/config.toml"
# Ubuntu sürüm yükseltmesinden sonra eski Python ortamı çalışmaz, yeniden kurulur
"$app/venv/bin/python" -m pip --version &>/dev/null || { rm -rf "$app/venv"; python3 -m venv "$app/venv"; }
"$app/venv/bin/pip" install -q --disable-pip-version-check -r "$app/requirements.txt"

cd "$app"
py="$app/venv/bin/python"
data="$("$py" -c 'import tomllib; print(tomllib.load(open("config.toml","rb"))["data_dir"])')"
[[ "$data" = /* && "$data" != / ]] || { echo "data_dir tam bir Linux yolu olmalı, ör. /srv/tunalogger (şu an: $data)" >&2; exit 1; }
install -d -m 700 -o tunalogger -g tunalogger "$data"

IFS=, read -ra name_list <<<"$names"
runuser -u tunalogger -- "$py" -m tunalogger -c config.toml init "${name_list[@]}"
[[ -f "$data/state/accounts.json" ]] || runuser -u tunalogger -- "$py" -m tunalogger -c config.toml user "$admin"

# UDP patlamalarında çekirdek tamponu dolup log düşmesin
echo 'net.core.rmem_max = 67108864' >/etc/sysctl.d/60-tunalogger.conf
sysctl -q -p /etc/sysctl.d/60-tunalogger.conf

cat >/etc/systemd/system/tunalogger.service <<UNIT
[Unit]
Description=TunaLogger syslog ve 5651 arsivi
After=network-online.target remote-fs.target
Wants=network-online.target
RequiresMountsFor=$data

[Service]
User=tunalogger
Group=tunalogger
WorkingDirectory=$app
ExecStart=$py -m tunalogger -c config.toml run
Environment=PYTHONDONTWRITEBYTECODE=1
UMask=0077
Restart=always
RestartSec=5
KillMode=mixed
TimeoutStopSec=45
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=$data

[Install]
WantedBy=multi-user.target
UNIT

backup="$("$py" -c 'import tomllib; print(tomllib.load(open("config.toml","rb")).get("backup",{}).get("dir",""))')"
if [[ -n "$backup" ]]; then
  sed -i "s|^ReadWritePaths=.*|& -$backup|" /etc/systemd/system/tunalogger.service
fi

# Yalnızca tanımlı firewall'lar syslog, yalnızca belirtilen ağlar panele ve portala ulaşabilir. ufw kapalıysa kurallar hazır bekler.
"$py" - <<'PY' | while read -r ip port proto; do ufw allow proto "$proto" from "$ip" to any port "$port" comment tunalogger >/dev/null </dev/null; done
import tomllib
c = tomllib.load(open("config.toml", "rb"))
col = {"udp_port": 514, "tcp_port": 0, "tls_port": 0} | c.get("collector", {})
for fw in c.get("firewall", []):
    for ip in fw["ips"]:
        for key, proto in (("udp_port", "udp"), ("tcp_port", "tcp"), ("tls_port", "tcp")):
            if col[key]:
                print(ip, col[key], proto)
        hs = {"enabled": False, "radius_port": 1812} | c.get("hotspot", {})
        if hs["enabled"]:
            print(ip, hs["radius_port"], "udp")
PY
web="$("$py" -c 'import tomllib; print(tomllib.load(open("config.toml","rb")).get("web",{}).get("port",8443))')"
portal="$("$py" -c 'import tomllib; h=tomllib.load(open("config.toml","rb")).get("hotspot",{}); print(h.get("port",8080) if h.get("enabled") else "")')"
IFS=, read -ra guests <<<"$guest_from"
for n in "${guests[@]}"; do [[ -z "$portal" ]] || ufw allow proto tcp from "$n" to any port "$portal" comment tunalogger >/dev/null </dev/null; done
[[ -z "$portal" || -n "$guest_from" ]] || echo "UYARI: hotspot açık ama --guest-from verilmedi; misafirler portala ulaşamaz" >&2
IFS=, read -ra nets <<<"$panel_from${agent_from:+,$agent_from}"
for n in "${nets[@]}"; do ufw allow proto tcp from "$n" to any port "$web" comment tunalogger >/dev/null </dev/null; done

systemctl daemon-reload
systemctl enable -q --now tunalogger
sleep 5
systemctl is-active --quiet tunalogger || { journalctl -u tunalogger -n 30 --no-pager; exit 1; }

echo "Kurulum bitti. Panel: https://${name_list[0]}:$web"
echo "FortiGate ve yönetici bilgisayarlarına yüklenecek sertifika: $data/keys/server.crt"
ufw status | grep -q "Status: active" || echo "UYARI: ufw kapalı. SSH erişiminize izin verip açın: sudo ufw allow OpenSSH && sudo ufw enable"
