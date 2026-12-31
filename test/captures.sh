#!/bin/bash
# Refait les captures du README avec des données fictives : bash test/captures.sh [DOSSIER]
#
# Tout tourne dans un réseau isolé, sans accès au poste ni à Internet : les adresses 10.20.0.x n'existent
# que là. À relancer quand l'interface change. Outils en plus de test/lancer.sh : unshare, ip (iproute2).
set -euo pipefail
ICI=$(cd "$(dirname "$0")/.." && pwd)
if [ -z "${ISOLE:-}" ]; then
	W=$(mktemp -d "${TMPDIR:-/tmp}/bastion-captures.XXXXXX")
	trap 'rm -rf -- "$W"' EXIT
	cd "$ICI"
	go build -ldflags "-X main.version=v0.13.0" -o "$W/bastion" ./cmd/bastion
	go build -o "$W/faux-ssh" ./test/captures/ssh
	mkdir -p "${1:-docs/images/screenshots}"
	ISOLE="$W" unshare --map-root-user --net "$ICI/test/captures.sh" "$(realpath "${1:-docs/images/screenshots}")"
	mogrify -strip -colors 256 "${1:-docs/images/screenshots}"/*.png # trois fois plus léger, sans différence visible
	exit
fi

W="$ISOLE"
cd "$W"
ip link set lo up
for n in 1 11 21 31; do ip addr add "10.20.0.$n/32" dev lo; done
trap 'kill $(jobs -p) 2>/dev/null || true; wait' EXIT
mkdir data
export BASTION_DATA="$W/data" BASTION_SOCKET="$W/gw.sock" BASTION_KEY_FILE="$W/key" BASTION_RESEAUX=10.20.0.0/24 \
	BASTION_HOST=bastion.exemple.lan BASTION_LISTEN=10.20.0.1:443 BASTION_CERT="$W/crt.pem" BASTION_CERT_KEY="$W/key.pem" \
	BASTION_VERIFS="$W/verifs.json" BASTION_MAJ_DISPONIBLE="$W/disponible.json" BASTION_MAJ_SYSTEME="$W/maj-systeme.json"
certificat() { # NOM FICHIER...
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 300 -subj "/CN=$1" \
		-addext "subjectAltName=DNS:$1,DNS:console.$1,DNS:*.console.$1" -keyout "$2" -out "$3" 2>/dev/null
}
certificat bastion.exemple.lan key.pem crt.pem
certificat carte.exemple.lan carte-key.pem carte-crt.pem
(umask 077 && ./bastion genkey >key && openssl rand -hex 4 >secret && tigervncpasswd -f <secret >vncpasswd.bin)
Xvnc :20 -interface 10.20.0.11 -rfbport 5900 -geometry 1280x760 -depth 24 -SecurityTypes VncAuth \
	-PasswordFile vncpasswd.bin -AlwaysShared >xvnc.log 2>&1 &
./faux-ssh 10.20.0.21:22 "$(cat secret)" >ssh.log 2>&1 &
./bastion gateway 2>gateway.log &
for _ in $(seq 100); do [ -S gw.sock ] && break; sleep 0.1; done
./bastion portal 2>portal.log &
export PORTAIL=$!
for _ in $(seq 100); do grep -q prêt portal.log && break; sleep 0.1; done
node "$ICI/test/captures/captures.mjs" "$W" "$1" || { cat gateway.log portal.log; exit 1; }
