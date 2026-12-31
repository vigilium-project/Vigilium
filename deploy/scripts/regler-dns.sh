#!/usr/bin/env bash
# Donne au bastion le serveur DNS interne, vérifie qu'il répond, et remet l'ancien réglage sinon.
#
#   sudo /opt/bastion/regler-dns.sh ADRESSE [DOMAINE]   par exemple 192.168.1.10 exemple.lan
#   sudo /opt/bastion/regler-dns.sh --retirer           revient aux serveurs donnés par le réseau
#
# Les serveurs déjà connus (DHCP, netplan) restent : ils servent aux autres noms. Le DOMAINE va au serveur interne
# seul. Il est indispensable s'il finit par « .local » : sans lui, systemd-resolved garde ces noms pour mDNS et ne
# les demande jamais au DNS. Il complète aussi les noms courts.
#
# Codes de sortie : 0 réussite ; 1 échec, l'ancien réglage est remis ; 2 mauvais usage.
set -euo pipefail
umask 022

# Racine et port de remplacement, pour deploy/scripts/test-maj.sh uniquement. Vides sur un vrai serveur.
RACINE="${BASTION_RACINE_ESSAI:-}"
PORT="${BASTION_PORT_DNS_ESSAI:-53}"
FICHIER="$RACINE/etc/systemd/resolved.conf.d/vigilium.conf"
TEMOIN=archive.ubuntu.com # un nom public que ce serveur doit de toute façon savoir résoudre
MODIFIE=0

arreter() {
	printf 'ERREUR : %s\n' "$*" >&2
	exit 1
}

usage() {
	sed -n '2,5s/^# \{0,1\}//p' "$0" >&2
	exit 2
}

resout() { timeout 15 getent ahosts "$1" >/dev/null 2>&1; }

# Appelée à toute sortie du script : l'ancien réglage revient si le nouveau n'a pas été vérifié.
fin() {
	local code=$?
	trap '' INT TERM HUP
	if [ "$MODIFIE" = 1 ]; then
		rm -f -- "$FICHIER"
		[ ! -e "$FICHIER.avant" ] || mv -fT "$FICHIER.avant" "$FICHIER"
		systemctl restart systemd-resolved || echo "systemd-resolved ne redémarre pas : systemctl status systemd-resolved" >&2
	fi
	rm -f -- "$FICHIER.avant"
	exit "$code"
}

principal() {
	local ici adresse="${1:-}" domaine="${2:-}" public=1
	ici="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
	# shellcheck source=deploy/scripts/lib-maj.sh
	. "$ici/lib-maj.sh"
	if [ $# -lt 1 ] || [ $# -gt 2 ]; then usage; fi
	if [ "$adresse" = --retirer ]; then
		[ $# = 1 ] || usage
	else
		domaine="${domaine,,}"
		# Les valeurs vont dans un fichier de réglage : une adresse et un nom, rien d'autre.
		ipv4 "$adresse" || usage
		[ -z "$domaine" ] || domaine_valable "$domaine" || usage
		# 127.0.0.53 est systemd-resolved lui-même : il s'interrogerait sans fin.
		[[ "$adresse" != 127.* ]] || [ -n "$RACINE" ] || usage
	fi
	[ "$(id -u)" = 0 ] || [ -n "$RACINE" ] || arreter "à lancer en root (sudo)"
	systemctl is-active --quiet systemd-resolved ||
		arreter "systemd-resolved n'est pas actif : le DNS de ce serveur est réglé autrement, à la main"

	if [ "$adresse" = --retirer ]; then
		rm -f -- "$FICHIER"
		systemctl restart systemd-resolved
		echo "Serveur DNS interne retiré : ce serveur utilise de nouveau ceux que donne le réseau."
		return
	fi

	dns_repond "$adresse" "$PORT" ||
		arreter "$adresse ne répond pas aux questions DNS : adresse fausse, ou UDP 53 bloqué. Rien n'a été changé"
	resout "$TEMOIN" || public=0
	trap fin EXIT
	trap 'exit 1' INT TERM HUP
	mkdir -p "${FICHIER%/*}"
	[ ! -e "$FICHIER" ] || cp -p -- "$FICHIER" "$FICHIER.avant"
	MODIFIE=1
	{
		echo "# Écrit par regler-dns.sh. Pour le retirer : regler-dns.sh --retirer"
		printf '[Resolve]\nDNS=%s\n' "$adresse"
		[ -z "$domaine" ] || printf 'Domains=%s\n' "$domaine"
	} >"$FICHIER"
	systemctl restart systemd-resolved || arreter "systemd-resolved refuse ce réglage. L'ancien est remis"
	if [ "$public" = 1 ] && ! resout "$TEMOIN"; then
		arreter "avec $adresse, les noms d'Internet ne sont plus résolus. L'ancien réglage est remis"
	fi
	MODIFIE=0
	echo "Serveur DNS interne : $adresse${domaine:+, pour le domaine $domaine}."
	# Un serveur peut répondre et ne pas connaître le domaine : faute de frappe, ou mauvais serveur.
	if [ -n "$domaine" ] && command -v resolvectl >/dev/null &&
		! timeout 15 resolvectl query --type=SOA "$domaine" >/dev/null 2>&1; then
		echo "ATTENTION : ce serveur répond, mais ne connaît pas le domaine $domaine. Vérifier l'adresse et le domaine."
	fi
	systemctl start bastion-verifs 2>/dev/null || true
}

principal "$@"
