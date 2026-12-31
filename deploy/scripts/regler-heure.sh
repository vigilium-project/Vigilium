#!/usr/bin/env bash
# Règle les serveurs de temps du bastion, vérifie qu'ils répondent, et remet l'ancien réglage sinon.
#
#   sudo /opt/bastion/regler-heure.sh --public              serveurs publics d'Ubuntu, authentifiés
#   sudo /opt/bastion/regler-heure.sh SERVEUR [SERVEUR...]  serveurs choisis, en NTP simple
#   sudo /opt/bastion/regler-heure.sh --pays FR             serveurs publics d'un pays, en NTP simple
#
# « --public » demande chrony : plusieurs serveurs comparés entre eux, et une heure authentifiée (NTS).
# systemd-timesyncd ne sait faire ni l'un ni l'autre. « --pays » est un repli, quand NTS est bloqué : personne
# n'authentifie cette heure. Guide : maintenance.md, « Heure du serveur ».
#
# Codes de sortie : 0 réussite ; 1 échec, l'ancien réglage est remis ; 2 mauvais usage.
set -euo pipefail
umask 022

# Racine de remplacement, pour deploy/scripts/test-maj.sh uniquement. Vide sur un vrai serveur.
RACINE="${BASTION_RACINE_ESSAI:-}"
CHRONY="$RACINE/etc/chrony/sources.d/vigilium.sources"
UBUNTU="$RACINE/etc/chrony/sources.d/ubuntu-ntp-pools.sources"
TIMESYNCD="$RACINE/etc/systemd/timesyncd.conf.d/vigilium.conf"
# Les serveurs déclarés d'office par Ubuntu 26.04. Ubuntu 24.04 ne les déclare pas.
PUBLICS=(1.ntp.ubuntu.com 2.ntp.ubuntu.com 3.ntp.ubuntu.com 4.ntp.ubuntu.com)
CLES="$RACINE/var/lib/chrony"
SYNCHRO="$RACINE/run/systemd/timesync/synchronized"
ATTENTE="${BASTION_DELAI_ESSAI:-30}" # secondes laissées aux serveurs pour répondre
SERVICE=""
FICHIER=""
SAUVE=""   # copie de l'ancien réglage, dans le même dossier que lui : la remettre ne demande aucune place
MODIFIE=0 # 1 tant que le nouveau réglage n'est pas vérifié

arreter() {
	printf 'ERREUR : %s\n' "$*" >&2
	exit 1
}

usage() {
	sed -n '2,9s/^# \{0,1\}//p' "$0" >&2
	exit 2
}

# a_l_heure SERVEUR... : vrai si l'horloge est réglée et qu'un des serveurs demandés y contribue. D'autres
# peuvent être déclarés ailleurs (chrony.conf d'Ubuntu 24.04, DHCP) et répondre à leur place. L'état du
# noyau ne suffit pas non plus : il garde plusieurs heures la réussite d'un ancien réglage.
a_l_heure() {
	for _ in $(seq "$ATTENTE"); do
		if [ "$SERVICE" = chrony ]; then
			if chronyc waitsync 1 0 0 1 >/dev/null 2>&1 && chronyc -c -N sources 2>/dev/null |
				awk -F , -v noms=" $* " '$2 ~ /^[*+-]$/ && index(noms, " " $3 " ") { vu = 1 } END { exit !vu }'; then
				return 0
			fi
		elif [ -e "$SYNCHRO" ]; then
			return 0
		fi
		sleep 1
	done
	return 1
}

# port_ouvert SERVEUR PORT : vrai si une connexion TCP aboutit.
# shellcheck disable=SC2016 # $1 et $2 sont lus par le bash lancé, jamais mêlés à la commande
port_ouvert() { timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$1" "$2" 2>/dev/null; }

# diagnostic PUBLIC SERVEUR... : la cause la plus probable du silence des serveurs, dans l'ordre où les obstacles se
# présentent : nom, négociation NTS (TCP 4460), date qui fait refuser leurs certificats, puis l'heure (UDP 123).
# À appeler avant de remettre l'ancien réglage : chrony est interrogé.
diagnostic() {
	local public="$1" s joints=() ouverts="" tls=""
	shift
	for s in "$@"; do ! timeout 10 getent ahosts "$s" >/dev/null 2>&1 || joints+=("$s"); done
	if [ "${#joints[@]}" = 0 ]; then
		echo "DNS : aucun de ces noms n'est résolu par ce serveur. Vérifier son serveur DNS (regler-dns.sh)"
		return
	fi
	if [ "$public" = 1 ]; then
		for s in "${joints[@]}"; do
			! port_ouvert "$s" 4460 || { ouverts="$s" && break; }
		done
		if [ -z "$ouverts" ]; then
			echo "NTS : la sortie TCP 4460 est bloquée, ou le réseau ne mène pas à Internet"
			return
		fi
		tls="$(timeout 10 openssl s_client -connect "$ouverts:4460" -servername "$ouverts" </dev/null 2>&1)" || true
		case "$tls" in
		*"not yet valid"* | *"has expired"*)
			echo "écart de date : ce serveur se croit le $(date '+%d/%m/%Y à %H:%M'), les certificats sont refusés. Corriger : date -s \"AAAA-MM-JJ HH:MM:SS\""
			return
			;;
		esac
	fi
	# Sixième champ : les dernières réponses reçues. Zéro : aucune.
	if [ "$SERVICE" = chrony ] && chronyc -c -N sources 2>/dev/null |
		awk -F , -v noms=" $* " 'index(noms, " " $3 " ") && $6 + 0 > 0 { vu = 1 } END { exit !vu }'; then
		echo "les serveurs répondent, mais chrony ne les retient pas : ils ne sont pas à l'heure eux-mêmes, ou se contredisent"
		return
	fi
	echo "UDP 123 : aucune réponse. Port bloqué par un pare-feu, adresse fausse, ou service NTP arrêté"
}

# remettre : le réglage et les clés NTS d'avant.
remettre() {
	local f
	systemctl stop "$SERVICE"
	rm -f -- "$FICHIER"
	[ "$SERVICE" != chrony ] || rm -f -- "$UBUNTU" "$UBUNTU.origine"
	for f in "$SAUVE"/reglage/*; do
		[ ! -e "$f" ] || mv -f -- "$f" "${FICHIER%/*}/"
	done
	find "$SAUVE/cles" -name '*.nts' -exec mv -f -t "$CLES" {} +
	systemctl start "$SERVICE" || echo "$SERVICE ne redémarre pas : sudo systemctl status $SERVICE" >&2
}

# Appelée à toute sortie du script : échec, disque plein, interruption.
fin() {
	local code=$?
	trap '' INT TERM HUP
	[ "$MODIFIE" = 0 ] || remettre || true
	[ -z "$SAUVE" ] || rm -rf -- "$SAUVE"
	exit "$code"
}

principal() {
	local s public=0 pays="" cause
	case "${1:-}" in
	'' | --help | -h) usage ;;
	--public)
		[ $# = 1 ] || usage
		public=1
		;;
	--pays)
		if [ $# != 2 ] || ! [[ "$2" =~ ^[A-Za-z]{2}$ ]]; then usage; fi
		pays="${2,,}"
		[ "$pays" != gb ] || pays=uk # le seul pays que pool.ntp.org range sous un autre code
		;;
	*)
		for s in "$@"; do
			# Un nom DNS ou une adresse IP, rien d'autre : la valeur va dans un fichier de réglage.
			[[ "$s" =~ ^[A-Za-z0-9]([A-Za-z0-9.:-]{0,251}[A-Za-z0-9])?$ ]] || {
				echo "ERREUR : serveur de temps invalide : $s" >&2
				exit 2
			}
		done
		;;
	esac
	[ "$(id -u)" = 0 ] || [ -n "$RACINE" ] || arreter "à lancer en root (sudo)"

	if [ -d "${CHRONY%/*}" ] && systemctl cat chrony.service >/dev/null 2>&1; then
		SERVICE=chrony
		FICHIER="$CHRONY"
	elif systemctl cat systemd-timesyncd.service >/dev/null 2>&1; then
		SERVICE=systemd-timesyncd
		FICHIER="$TIMESYNCD"
	else
		arreter "ni chrony ni systemd-timesyncd n'est installé : sudo apt install chrony"
	fi
	if [ "$public" = 1 ]; then
		[ "$SERVICE" = chrony ] ||
			arreter "les serveurs publics authentifiés demandent chrony, qui remplace systemd-timesyncd : sudo apt install chrony"
		set -- "${PUBLICS[@]}"
	fi
	if [ -n "$pays" ]; then
		set -- "$pays.pool.ntp.org"
		# Un pays peut n'avoir aucun serveur inscrit : la liste mondiale le remplace.
		timeout 10 getent ahosts "$1" >/dev/null 2>&1 || set -- pool.ntp.org
	fi
	echo "Réglage de $SERVICE sur $*, puis attente d'une réponse (jusqu'à $ATTENTE s)"

	trap fin EXIT
	trap 'exit 1' INT TERM HUP
	trap '' PIPE # une sortie fermée devient une erreur ordinaire, donc un retour arrière
	mkdir -p "${FICHIER%/*}"
	SAUVE="$(mktemp -d "${FICHIER%/*}/.vigilium-XXXXXX")"
	mkdir "$SAUVE/reglage" "$SAUVE/cles"
	for s in "$FICHIER" "$UBUNTU" "$UBUNTU.origine"; do
		[ "$SERVICE" = chrony ] || [ "$s" = "$FICHIER" ] || continue
		[ ! -e "$s" ] || cp -p -- "$s" "$SAUVE/reglage/"
	done

	MODIFIE=1
	systemctl stop "$SERVICE" || true
	if [ "$public" = 1 ]; then
		# chrony garde les clés NTS déjà négociées et répondrait avec elles, même si TCP 4460 est bloqué :
		# l'essai réussirait, et l'heure se perdrait plus tard. Il les écrit en s'arrêtant.
		if [ -d "$CLES" ]; then find "$CLES" -maxdepth 1 -name '*.nts' -exec mv -f -t "$SAUVE/cles" {} +; fi
		if [ ! -e "$UBUNTU" ] && [ -e "$UBUNTU.origine" ]; then mv -T "$UBUNTU.origine" "$UBUNTU"; fi
		# Quand Ubuntu fournit sa liste, elle suffit : ses correctifs la tiennent à jour.
		if [ -e "$UBUNTU" ]; then
			rm -f -- "$FICHIER"
		else
			printf 'pool %s iburst maxsources 1 nts prefer\n' "$@" >"$FICHIER"
		fi
	elif [ "$SERVICE" = chrony ]; then
		if [ -n "$pays" ]; then
			printf 'pool %s iburst maxsources 4\n' "$1" >"$FICHIER"
		else
			printf 'server %s iburst\n' "$@" >"$FICHIER"
		fi
		# Les serveurs d'Ubuntu exigent NTS. Déclarés mais injoignables, ils font ignorer les autres.
		[ ! -e "$UBUNTU" ] || mv -T "$UBUNTU" "$UBUNTU.origine"
	else
		printf '[Time]\nNTP=%s\n' "$*" >"$FICHIER"
		rm -f -- "$SYNCHRO" # recréé par le service une fois l'horloge réglée
	fi
	if ! systemctl start "$SERVICE" || ! a_l_heure "$@"; then
		cause="$(diagnostic "$public" "$@")"
		arreter "aucune heure reçue de $*. Cause : $cause. L'ancien réglage est remis"
	fi
	MODIFIE=0
	systemctl enable --quiet "$SERVICE" 2>/dev/null || true
	systemctl start bastion-verifs 2>/dev/null || true # la page « Mise à jour » se met à jour aussitôt
	echo "Serveur à l'heure, réglé sur $*."
	[ -z "$pays" ] || echo "Cette heure n'est PAS authentifiée : qui contrôle le trajet peut la fausser. Dès que possible : regler-heure.sh --public"
}

principal "$@"
