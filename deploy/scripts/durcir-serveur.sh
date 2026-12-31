#!/usr/bin/env bash
# Durcit le serveur Ubuntu qui porte Vigilium. FACULTATIF : chaque réglage est proposé, un par un.
#
#   sudo /opt/bastion/durcir-serveur.sh             propose les réglages
#   sudo /opt/bastion/durcir-serveur.sh --voir      montre l'état, ne change rien
#   sudo /opt/bastion/durcir-serveur.sh --annuler   retire tout ce que ce script a posé
#
# Rien d'existant n'est modifié : trois fichiers sont ajoutés, et retirés par --annuler. Le réglage SSH est
# annulé de lui-même s'il n'est pas confirmé depuis une DEUXIÈME connexion : on ne s'enferme pas dehors.
# Aucun pare-feu n'est posé : il dépend de votre réseau (modèle : deploy/bastion.nft).
set -euo pipefail
export LC_ALL=C.UTF-8

# Racine de remplacement, pour deploy/scripts/test-maj.sh uniquement. Vide sur un vrai serveur.
RACINE="${BASTION_RACINE_ESSAI:-}"
SSH="$RACINE/etc/ssh/sshd_config.d/00-vigilium.conf"
NOYAU="$RACINE/etc/sysctl.d/90-vigilium.conf"
CORRECTIFS="$RACINE/etc/apt/apt.conf.d/52vigilium-correctifs"

# Guide ANSSI « Recommandations de sécurité relatives à un système GNU/Linux », R9, R11 et R14 : seulement les
# réglages sans effet sur le fonctionnement d'un serveur.
REGLAGES=(
	kernel.dmesg_restrict=1
	kernel.kptr_restrict=2
	kernel.randomize_va_space=2
	kernel.sysrq=0
	kernel.yama.ptrace_scope=1
	fs.suid_dumpable=0
	fs.protected_fifos=2
	fs.protected_regular=2
	fs.protected_symlinks=1
	fs.protected_hardlinks=1
)

err() { printf 'ERREUR : %s\n' "$*" >&2; }

# reglage_ssh NOM : la valeur réellement appliquée par sshd, vide si elle est illisible.
reglage_ssh() { sshd -T 2>/dev/null | awk -v n="$1" '$1 == n && !vu { print $2; vu = 1 }'; }

correctifs_actifs() {
	command -v unattended-upgrade >/dev/null &&
		grep -q '"[1-9][0-9]*"' <<<"$(apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null)"
}

# noyau_en_retard : les réglages différents de la recommandation, avec leur valeur actuelle.
noyau_en_retard() {
	local r v
	for r in "${REGLAGES[@]}"; do
		v="$(sysctl -n "${r%%=*}" 2>/dev/null)" || continue # réglage absent de ce noyau
		[ "$v" = "${r#*=}" ] || printf '%s=%s\n' "${r%%=*}" "$v"
	done
}

voir() {
	local v
	echo "SSH du serveur"
	if ! command -v sshd >/dev/null; then
		echo "  pas de serveur SSH"
	else
		for v in passwordauthentication kbdinteractiveauthentication permitrootlogin x11forwarding; do
			printf '  %-32s %s\n' "$v" "$(reglage_ssh "$v" || true)"
		done
	fi
	echo "Correctifs de sécurité automatiques"
	if correctifs_actifs; then echo "  actifs"; else echo "  inactifs"; fi
	echo "Noyau"
	v="$(noyau_en_retard)"
	# shellcheck disable=SC2086 # une ligne par réglage, sans espace
	if [ -z "$v" ]; then echo "  réglages recommandés en place"; else printf '  à durcir : %s\n' $v; fi
	echo "Ports ouverts vers le réseau"
	ss -Hltn 2>/dev/null | awk '$4 !~ /^(127\.|\[::1\])/ { print "  " $4 }' | sort -u
}

# cle_ssh_de COMPTE : vrai si une clé SSH valable permet déjà à ce compte de se connecter.
cle_ssh_de() {
	local f dossier
	dossier="$(getent passwd "$1" | cut -d : -f 6)"
	for f in "$RACINE$dossier/.ssh/authorized_keys" "$RACINE$dossier/.ssh/authorized_keys2"; do
		if [ -s "$f" ] && ssh-keygen -lf "$f" >/dev/null 2>&1; then return 0; fi
	done
	return 1
}

recharger_ssh() { systemctl try-reload-or-restart ssh; }

retirer_ssh() {
	trap - EXIT HUP INT TERM
	rm -f "$SSH"
	recharger_ssh || true
}

durcir_ssh() {
	local compte="${SUDO_USER:-root}"
	command -v sshd >/dev/null || return 0
	echo
	if [ "$(reglage_ssh passwordauthentication) $(reglage_ssh kbdinteractiveauthentication)" = "no no" ] &&
		[ "$(reglage_ssh permitrootlogin)" != yes ]; then
		echo "1. SSH : déjà limité aux clés."
		return 0
	fi
	echo "1. SSH : n'accepter que les clés, plus aucun mot de passe."
	if ! cle_ssh_de "$compte"; then
		echo "   Impossible pour l'instant : le compte $compte n'a pas de clé SSH sur ce serveur, il ne pourrait plus se"
		echo "   connecter. Depuis votre poste : ssh-keygen -t ed25519, puis copier la clé publique dans"
		echo "   ~$compte/.ssh/authorized_keys, et relancer ce script."
		return 0
	fi
	continuer "   Les comptes sans clé ne pourront plus se connecter à distance." || return 0
	# Une déconnexion ou un Ctrl+C pendant l'essai remet l'accès comme avant.
	trap 'retirer_ssh; echo; echo "SSH : réglage annulé."; exit 1' HUP INT TERM
	trap retirer_ssh EXIT
	install -d -m 0755 "${SSH%/*}"
	cat >"$SSH" <<'FIN'
# Posé par durcir-serveur.sh. Pour revenir en arrière : sudo /opt/bastion/durcir-serveur.sh --annuler
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
X11Forwarding no
FIN
	if ! sshd -t || ! recharger_ssh || [ "$(reglage_ssh passwordauthentication)" != no ]; then
		retirer_ssh
		err "réglage refusé par le serveur SSH : il est annulé, rien n'a changé"
		return 1
	fi
	echo
	echo "   GARDEZ cette fenêtre ouverte. Ouvrez une DEUXIÈME connexion SSH depuis votre poste, maintenant."
	if continuer "   La deuxième connexion a réussi ?"; then
		trap - EXIT HUP INT TERM
		echo "   Fait : SSH n'accepte plus que les clés."
	else
		retirer_ssh
		echo "   Réglage annulé : SSH fonctionne comme avant."
	fi
}

durcir_correctifs() {
	echo
	if correctifs_actifs; then
		echo "2. Correctifs de sécurité d'Ubuntu : déjà installés automatiquement."
		return 0
	fi
	echo "2. Installer chaque jour les correctifs de sécurité d'Ubuntu. Jamais de redémarrage automatique : la page"
	echo "   « Mise à jour » du portail dit quand il en faut un."
	continuer "   Un service peut redémarrer de lui-même si son paquet est corrigé." || return 0
	command -v unattended-upgrade >/dev/null || apt-get install -y unattended-upgrades
	install -d -m 0755 "${CORRECTIFS%/*}"
	cat >"$CORRECTIFS" <<'FIN'
// Posé par durcir-serveur.sh. Pour revenir en arrière : sudo /opt/bastion/durcir-serveur.sh --annuler
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
Unattended-Upgrade::Automatic-Reboot "false";
FIN
	echo "   Fait."
}

durcir_noyau() {
	local avant r
	avant="$(noyau_en_retard)"
	echo
	if [ -z "$avant" ]; then
		echo "3. Noyau : réglages recommandés déjà en place."
		return 0
	fi
	echo "3. Noyau : fermer les informations utiles à une attaque locale et les vidages mémoire privilégiés."
	# shellcheck disable=SC2086 # une ligne par réglage, sans espace
	printf '   valeur actuelle : %s\n' $avant
	continuer "   Sans effet sur Vigilium." || return 0
	install -d -m 0755 "${NOYAU%/*}"
	{
		echo "# Posé par durcir-serveur.sh. Pour revenir en arrière : sudo /opt/bastion/durcir-serveur.sh --annuler"
		# Valeurs d'avant, remises par --annuler. Un second passage garde les premières.
		if [ -f "$NOYAU" ]; then grep -v '^# ' "$NOYAU" || true; fi
		while read -r r; do
			[ -f "$NOYAU" ] && grep -qF "#avant ${r%%=*}=" "$NOYAU" && continue
			printf '#avant %s\n' "$r"
			printf '%s\n' "${REGLAGES[@]}" | grep -F "${r%%=*}="
		done <<<"$avant"
	} >"$NOYAU.neuf"
	mv -fT "$NOYAU.neuf" "$NOYAU"
	sysctl -q -p "$NOYAU"
	echo "   Fait."
}

annuler() {
	local r rien=1
	if [ -f "$NOYAU" ]; then
		while read -r _ r; do
			sysctl -q -w "$r" || err "à remettre au prochain redémarrage : $r"
		done < <(grep '^#avant ' "$NOYAU" || true)
		rm -f "$NOYAU"
		rien=0
		echo "Noyau : valeurs d'avant remises."
	fi
	if [ -f "$CORRECTIFS" ]; then
		rm -f "$CORRECTIFS"
		rien=0
		echo "Correctifs automatiques : réglage retiré, celui d'Ubuntu s'applique de nouveau."
	fi
	if [ -f "$SSH" ]; then
		retirer_ssh
		rien=0
		echo "SSH : réglage retiré, celui du serveur s'applique de nouveau."
	fi
	[ "$rien" = 0 ] || echo "Rien à retirer : ce script n'avait rien posé."
}

principal() {
	ICI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
	# shellcheck source=deploy/scripts/lib-maj.sh
	. "$ICI/lib-maj.sh"
	case "${1:-}" in
	'' | --voir | --annuler) ;;
	*)
		sed -n '2,7s/^# \{0,1\}//p' "$0" >&2
		exit 2
		;;
	esac
	[ "$(id -u)" = 0 ] || [ -n "$RACINE" ] || {
		err "à lancer en root (sudo)"
		exit 1
	}
	case "${1:-}" in
	--voir) voir ;;
	--annuler) annuler ;;
	*)
		durcir_ssh
		durcir_correctifs
		durcir_noyau
		echo
		echo "Terminé. État : $0 --voir     Retour en arrière : $0 --annuler"
		;;
	esac
}

principal "$@"
