#!/usr/bin/env bash
set -euo pipefail
STUDENT="${1:-${SUDO_USER:-}}"
[ -n "$STUDENT" ] || { echo "usage: sudo ./setup/setup.sh   (run with sudo from your normal account)"; exit 1; }
[ "$STUDENT" != "root" ] || { echo "do not use root as the lab user; run 'sudo ./setup/setup.sh' from your normal account"; exit 1; }
SRC="$(cd "$(dirname "$0")/.." && pwd)"
LAB=/opt/osint-lab
DATA=$LAB/data
VENV=$LAB/venv
export PLAYWRIGHT_BROWSERS_PATH=$LAB/pw-browsers
log() { echo -e "\n\033[1;31m[osint-lab]\033[0m $*"; }

[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
. /etc/os-release
case "$VERSION_ID" in
  26.04|24.04) echo "[osint-lab] Ubuntu $VERSION_ID" ;;
  *) echo "[osint-lab] 경고: Ubuntu $VERSION_ID 는 검증하지 않은 버전입니다 (26.04 권장)" ;;
esac
id "$STUDENT" >/dev/null 2>&1 || { echo "user $STUDENT not found"; exit 1; }

log "1/9 packages"
apt-get update -q
DEBIAN_FRONTEND=noninteractive apt-get install -y -q \
  nginx libnginx-mod-http-headers-more-filter php-fpm \
  dnsutils whois curl jq openssl python3-venv python3-pip libnss3-tools ca-certificates

log "2/9 files and python environment"
mkdir -p $LAB
rsync -a --delete --exclude data --exclude venv --exclude pw-browsers "$SRC"/ $LAB/ 2>/dev/null || cp -r "$SRC"/. $LAB/
python3 -m venv $VENV
$VENV/bin/pip install -q --upgrade pip
$VENV/bin/pip install -q -r $LAB/setup/requirements.txt
$VENV/bin/playwright install --with-deps chromium
chmod -R a+rX $LAB

log "3/9 lab network: dummy interface lab0 with documentation IPs + split DNS"
install -m 755 $LAB/setup/lab-net.sh /usr/local/sbin/osint-lab-net
cat > /etc/NetworkManager/conf.d/osint-lab.conf <<EOF
[keyfile]
unmanaged-devices=interface-name:lab0
EOF
systemctl reload NetworkManager 2>/dev/null || true

log "4/9 build lab data (stage 1: certificates, DNS zone, RDAP, CT, mail, logs)"
rm -rf $DATA
$VENV/bin/python $LAB/build/build.py stage1 --out $DATA
/usr/local/sbin/osint-lab-net up $DATA/labconfig.json

log "5/9 trust the lab root CA (system, python, chromium)"
cp $DATA/tls/root.pem /usr/local/share/ca-certificates/osint-lab-root.crt
update-ca-certificates >/dev/null
for H in /etc/skel "$(getent passwd "$STUDENT" | cut -d: -f6)" /root; do
  mkdir -p "$H/.pki/nssdb"
  certutil -d sql:"$H/.pki/nssdb" -L >/dev/null 2>&1 || certutil -d sql:"$H/.pki/nssdb" -N --empty-password
  certutil -d sql:"$H/.pki/nssdb" -D -n "OSINT Lab Root CA" >/dev/null 2>&1 || true
  certutil -d sql:"$H/.pki/nssdb" -A -t "C,," -n "OSINT Lab Root CA" -i $DATA/tls/root.pem
done
chown -R "$STUDENT": "$(getent passwd "$STUDENT" | cut -d: -f6)/.pki"
mkdir -p /etc/firefox/policies
cp $DATA/tls/root.pem /etc/firefox/policies/osint-lab-root.pem
cat > /etc/firefox/policies/policies.json <<EOF
{"policies": {"Certificates": {"Install": ["/etc/firefox/policies/osint-lab-root.pem"]},
              "DNSOverHTTPS": {"Enabled": false, "Locked": true}}}
EOF
cat > /etc/whois.conf <<EOF
\.example\$ whois.example
EOF
grep -q REQUESTS_CA_BUNDLE /etc/environment || cat >> /etc/environment <<EOF
REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
PLAYWRIGHT_BROWSERS_PATH=$LAB/pw-browsers
no_proxy=.example,localhost,127.0.0.1
NO_PROXY=.example,localhost,127.0.0.1
EOF

log "6/9 web servers (nginx + php-fpm)"
SOCK=$(ls /run/php/php[0-9]*-fpm.sock | head -1)
PHPSVC=$(basename "$SOCK" .sock)
$VENV/bin/python $LAB/setup/gen_nginx.py $DATA $LAB/sites "$SOCK" > /etc/nginx/sites-available/osint-lab.conf
ln -sf /etc/nginx/sites-available/osint-lab.conf /etc/nginx/sites-enabled/osint-lab.conf
rm -f /etc/nginx/sites-enabled/default
mkdir -p /var/lib/osint-lab && chown www-data: /var/lib/osint-lab
nginx -t

log "7/9 systemd services"
cat > /etc/systemd/system/osint-lab-net.service <<EOF
[Unit]
Description=OSINT lab network (lab0 + split DNS)
After=systemd-resolved.service network-online.target
Before=nginx.service osint-labnet.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/osint-lab-net up $DATA/labconfig.json
[Install]
WantedBy=multi-user.target
EOF
cat > /etc/systemd/system/osint-labnet.service <<EOF
[Unit]
Description=OSINT lab mock internet (DNS, WHOIS, OSINT mirrors)
After=osint-lab-net.service
Requires=osint-lab-net.service
[Service]
ExecStart=$VENV/bin/python $LAB/services/labnet.py --data $DATA
Restart=always
RestartSec=2
[Install]
WantedBy=multi-user.target
EOF
mkdir -p /etc/systemd/system/nginx.service.d
cat > /etc/systemd/system/nginx.service.d/osint-lab.conf <<EOF
[Unit]
After=osint-lab-net.service
Requires=osint-lab-net.service
EOF
systemctl daemon-reload
systemctl enable --now osint-lab-net.service osint-labnet.service
systemctl enable "$PHPSVC" nginx
systemctl restart "$PHPSVC" nginx
sleep 2

log "8/9 build lab data (stage 2: JARM, page hashes, urlscan screenshot)"
REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt HOME=/root $VENV/bin/python $LAB/build/build.py stage2 --out $DATA
systemctl restart osint-labnet

log "9/9 student workspace"
HOMEDIR="$(getent passwd "$STUDENT" | cut -d: -f6)"
rm -rf "$HOMEDIR/lab" && cp -r $LAB/student "$HOMEDIR/lab" && cp $DATA/case/* "$HOMEDIR/lab/case/"
cp -r "$HOMEDIR/lab" $LAB/student-pristine
install -m 755 $LAB/setup/labbrowser /usr/local/bin/labbrowser
install -m 755 $LAB/setup/lab-reset /usr/local/bin/lab-reset
grep -q osint-lab "$HOMEDIR/.bashrc" || cat >> "$HOMEDIR/.bashrc" <<EOF

# osint-lab
source $VENV/bin/activate
export PLAYWRIGHT_BROWSERS_PATH=$LAB/pw-browsers REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt
export no_proxy=.example,localhost,127.0.0.1 NO_PROXY=.example,localhost,127.0.0.1
cd ~/lab
EOF
chown -R "$STUDENT": "$HOMEDIR/lab" "$HOMEDIR/.bashrc"

log "self check"
runuser -u "$STUDENT" -- env HOME="$HOMEDIR" bash -lc "source $VENV/bin/activate; export PLAYWRIGHT_BROWSERS_PATH=$LAB/pw-browsers \
  REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt; cd ~/lab && python labcheck.py"
log "done. If the last line says 16/16 checks passed, shut down the VM and take a VirtualBox snapshot named 'clean'."
