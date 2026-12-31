#!/bin/bash
# Environnement d'essai local et jetable : faux poste VNC, passerelle, portail. Jamais sur un vrai serveur.
# usage : env.sh DOSSIER   (reste au premier plan, Ctrl+C arrête tout)
set -euo pipefail
mkdir -p "${1:?dossier de travail}"; W=$(cd "$1" && pwd); HERE=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$W/data"; cd "$W"; HOTE=${HOTE:-localhost}
export DISPLAY_NO=${DISPLAY_NO:-9} BASTION_DATA="$W/data" BASTION_SOCKET="$W/gw.sock" BASTION_KEY_FILE="$W/key" BASTION_DEV_LOOPBACK=1 \
  BASTION_HOST=$HOTE BASTION_LISTEN=127.0.0.1:${PORT:-8443} BASTION_CERT="$W/crt.pem" BASTION_CERT_KEY="$W/key.pem"
(cd "$HERE" && go build -o "$W/bastion" ./cmd/bastion && go build -o "$W/faux-ssh" ./test/captures/ssh)
[ -f key ] || { ./bastion genkey > key; chmod 600 key; }
[ -f crt.pem ] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj "/CN=$HOTE" \
  -addext "subjectAltName=DNS:$HOTE,DNS:console.$HOTE,DNS:*.console.$HOTE" -keyout key.pem -out crt.pem 2>/dev/null
openssl rand -hex 4 > vncpass; tigervncpasswd -f < vncpass > vncpasswd.bin; chmod 600 vncpass*
trap 'kill $(jobs -p) 2>/dev/null || true; wait' EXIT
Xvnc ":$DISPLAY_NO" -geometry 1600x900 -depth 24 -rfbport $((5900 + DISPLAY_NO)) -localhost -SecurityTypes VncAuth -PasswordFile vncpasswd.bin -AlwaysShared -BlacklistThreshold=100000 > xvnc.log 2>&1 &
sleep 1
DISPLAY=":$DISPLAY_NO" xterm -geometry 100x30+60+60 -fa Monospace -fs 12 -e "echo Poste de test; exec cat > '$W/frappe.txt'" > /dev/null 2>&1 &
mkdir -p distant
./faux-ssh "127.0.0.1:${PORT_SSH:-2222}" "$(cat vncpass)" "$W/distant" > ssh.log 2>&1 &
./bastion gateway 2> gateway.log &
echo $! > gateway.pid
for _ in $(seq 50); do [ -S gw.sock ] && break; sleep 0.1; done
./bastion portal 2> portal.log &
echo $! > portal.pid
for _ in $(seq 50); do grep -q prêt portal.log && break; sleep 0.1; done
export -p | grep BASTION_ > vars
touch ready; echo prêt
wait
