#!/usr/bin/env bash
# Vérifie que le serveur a tout ce qu'il faut pour que Vigilium fonctionne. NE MODIFIE RIEN.
#
#   sudo bash deploy/scripts/verifier-bastion.sh --prerequis   avant l'installation, depuis l'archive
#   sudo /opt/bastion/verifier-bastion.sh                      sur un bastion installé
#
# « --json » est l'usage de bastion-verifs.service : le résultat est écrit pour la page « Mise à jour »
# du portail, qui n'a pas le droit de contrôler elle-même le système.
#
# Codes de sortie : 0 rien à corriger ; 1 au moins un défaut ; 2 mauvais usage.
set -euo pipefail
export LC_ALL=C.UTF-8

# Racine de remplacement, pour deploy/scripts/test-maj.sh uniquement. Vide sur un vrai serveur.
RACINE="${BASTION_RACINE_ESSAI:-}"
SECRETS="$RACINE/etc/bastion"
DATA="$RACINE/var/lib/bastion"
SORTIE="$RACINE/run/bastion-verifs/etat.json"
SAUVEGARDES="${BASTION_SAUVEGARDES:-$RACINE/var/backups/vigilium-quotidien}"

MODE=texte
DEFAUTS=0
RESULTAT=""

# noter ETAT NOM CONSTAT [QUE FAIRE] : ok, info, attention (à surveiller) ou defaut (à corriger).
noter() {
	local marque
	[ "$1" != defaut ] || DEFAUTS=$((DEFAUTS + 1))
	if [ "$MODE" = json ]; then
		RESULTAT+="${RESULTAT:+,}$(printf '{"etat":"%s","nom":"%s","constat":"%s","faire":"%s"}' \
			"$1" "$(json "$2")" "$(json "$3")" "$(json "${4:-}")")"
		return
	fi
	case "$1" in
	ok) marque="ok          " ;;
	info) marque="info        " ;;
	attention) marque="À SURVEILLER" ;;
	*) marque="À CORRIGER  " ;;
	esac
	printf '%s  %s : %s\n' "$marque" "$2" "$3"
	[ -z "${4:-}" ] || printf '              -> %s\n' "$4"
}

actif() { systemctl is-active --quiet "$1"; }
au_demarrage() { systemctl is-enabled --quiet "$1" 2>/dev/null; }

# Le noyau sait si l'horloge est tenue par une source de temps, et l'oublie si elle ne répond plus
# pendant plusieurs heures : c'est cet état que rend timedatectl, quel que soit le service utilisé.
heure() {
	local service="" s source="" synchro reglage="sudo $ICI/regler-heure.sh --public"
	for s in chrony systemd-timesyncd; do
		if actif "$s"; then
			service="$s"
			break
		fi
	done
	# Seul chrony sait comparer plusieurs serveurs et authentifier l'heure.
	[ "$service" = chrony ] || reglage="sudo apt install chrony && $reglage"
	synchro="$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" || synchro=""
	if [ -z "$synchro" ]; then
		noter defaut "Heure du serveur" "état de l'horloge illisible : timedatectl ne répond pas" "sudo timedatectl"
		return
	elif [ "$synchro" != yes ]; then
		noter defaut "Heure du serveur" "horloge non synchronisée (${service:-aucun service de temps actif})" \
			"Sans heure juste, les codes TOTP sont refusés. $reglage"
		return
	fi
	# Source donnée si elle est lisible. chronyc change de compte : il échoue sous bastion-verifs.service,
	# qui n'en a pas le droit, et répond quand le script est lancé à la main.
	case "$service" in
	chrony) source="$(chronyc -c -n tracking 2>/dev/null | cut -d , -f 2)" || source="" ;;
	systemd-timesyncd) source="$(timedatectl show-timesync -p ServerName --value 2>/dev/null)" || source="" ;;
	esac
	# Le noyau garde cet état quelques heures après l'arrêt du service de temps.
	if [ -z "$service" ]; then
		noter attention "Heure du serveur" "juste pour l'instant, mais ni chrony ni systemd-timesyncd n'est actif" \
			"Vérifier quel service tient l'heure : maintenance.md, « Heure du serveur »"
		return
	fi
	if [ "$service" = systemd-timesyncd ]; then
		noter attention "Heure du serveur" "synchronisée par $service${source:+, source $source} : un seul serveur à la fois, sans authentification" "$reglage"
		return
	fi
	noter ok "Heure du serveur" "synchronisée par $service${source:+, source $source}"
}

systeme() {
	local nom
	if nom="$(systeme_essaye "$LISTE" "$RACINE/etc/os-release")"; then
		noter ok "Système" "$nom"
	else
		noter defaut "Système" "$nom : Vigilium n'y a pas été essayé" "Systèmes essayés : Ubuntu Server 24.04 et 26.04, processeur x86-64"
	fi
	[ ! -e "$RACINE/run/reboot-required" ] ||
		noter attention "Redémarrage" "un correctif Ubuntu attend un redémarrage" "Prévenir les utilisateurs, puis : sudo reboot"
}

dependances() {
	local manque
	if manque="$(dependances_manquantes "$LISTE")"; then
		noter ok "Dépendances" "toutes présentes, dans une version suffisante"
	else
		noter defaut "Dépendances" "${manque//$'\n'/ ; }" "sudo apt update && sudo apt full-upgrade, puis installer les paquets cités"
	fi
}

# disque DOSSIER : seuils de la page Supervision (2 Gio) et du refus d'enregistrer (512 Mio).
disque() {
	local libre etat=ok faire=""
	libre=$(($(df -Pk "$1" | awk 'NR == 2 { print $4 }') / 1024))
	if [ "$libre" -lt 512 ]; then
		etat=defaut
		faire="Les sessions sont refusées faute de place pour l'enregistrement : libérer de l'espace"
	elif [ "$libre" -lt 2048 ]; then
		etat=attention
		faire="Libérer de l'espace, ou réduire la durée de conservation"
	fi
	if [ "$libre" -lt 10240 ]; then libre="$libre Mio"; else libre="$((libre / 1024)) Gio"; fi
	noter "$etat" "Espace disque" "$libre libres" "$faire"
}

services() {
	local s arretes="" oublies="" echecs
	for s in bastion-gateway bastion-portal; do
		actif "$s" || arretes+="${arretes:+, }$s"
		au_demarrage "$s" || oublies+="${oublies:+, }$s"
	done
	if [ -n "$arretes" ]; then
		noter defaut "Services" "arrêtés : $arretes" "sudo systemctl status ${arretes//,/}"
	elif [ -n "$oublies" ]; then
		noter defaut "Services" "ne repartiront pas après un redémarrage : $oublies" "sudo systemctl enable ${oublies//,/}"
	else
		noter ok "Services" "passerelle et portail actifs, lancés au démarrage"
	fi
	echecs="$(systemctl list-units --state=failed --plain --no-legend 'bastion-*' 2>/dev/null | awk '{ print $1 }' |
		grep -v '^bastion-version-telecharger' | paste -sd ' ')" || echecs=""
	[ -z "$echecs" ] || noter defaut "Tâches en échec" "$echecs" "sudo systemctl status $echecs"
}

# Un secret lisible par un autre compte que root a peut-être déjà été lu.
secrets() {
	local f fautifs=""
	for f in "$SECRETS" "$SECRETS/vault-key" "$SECRETS/tls/key.pem"; do
		if [ ! -e "$f" ]; then
			fautifs+="${fautifs:+ ; }$f est absent"
		elif [ -n "$(find -L "$f" -maxdepth 0 \( -perm /077 -o ! -uid "$(id -u)" \))" ]; then
			fautifs+="${fautifs:+ ; }$f est accessible à d'autres que root"
		fi
	done
	if [ -n "$fautifs" ]; then
		noter defaut "Secrets du serveur" "$fautifs" "Rendre ces fichiers à root (chown root:root, chmod 0400, dossier 0700) et chercher qui a pu les lire"
	else
		noter ok "Secrets du serveur" "clé du coffre et clé du certificat réservées à root"
	fi
}

sauvegarde() {
	local date heures
	date="$(find "$SAUVEGARDES" -maxdepth 1 -type f -name 'bastion-*.db' -printf '%T@\n' 2>/dev/null | sort -n | tail -n 1)" || date=""
	if [ -z "$date" ]; then
		noter attention "Sauvegarde" "aucune sauvegarde de la base dans $SAUVEGARDES" \
			"Planifier la sauvegarde quotidienne : backup.md. Autre dossier : variable BASTION_SAUVEGARDES de bastion-verifs"
		return
	fi
	heures=$((($(date +%s) - ${date%.*}) / 3600))
	if [ "$heures" -gt 48 ]; then
		noter defaut "Sauvegarde" "la dernière date de $((heures / 24)) jours" "La sauvegarde quotidienne échoue : journalctl -t vigilium-sauvegarde"
	else
		noter ok "Sauvegarde" "la dernière date de $heures h"
	fi
}

parefeu() {
	if systemctl is-failed --quiet nftables; then
		noter defaut "Pare-feu" "nftables n'a pas pu charger les règles : ce serveur n'est plus filtré" \
			"sudo nft -c -f /etc/nftables.conf dit quelle ligne est refusée"
	elif au_demarrage nftables; then
		noter ok "Pare-feu" "nftables chargé au démarrage"
	else
		noter info "Pare-feu" "Vigilium n'en pose pas, et nftables n'est pas chargé au démarrage de ce serveur" \
			"Le filtrer ici ou sur le pare-feu du réseau : en entrée, TCP 443 et 22 seulement. Modèle : deploy/bastion.nft"
	fi
}

# Ce qu'un attaquant essaierait d'abord sur le serveur lui-même. Vigilium ne le règle pas : il le signale.
exposition() {
	local v outil="sudo $ICI/durcir-serveur.sh" ouvertes=""
	if command -v sshd >/dev/null; then
		v="$(sshd -T 2>/dev/null | awk '$1 ~ /^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin)$/ { print $1 "=" $2 }')" || v=""
		if [ -z "$v" ]; then
			noter info "SSH du serveur" "réglage illisible d'ici" "$outil --voir"
		else
			! grep -qx 'permitrootlogin=yes' <<<"$v" || ouvertes="root peut se connecter par mot de passe"
			! grep -qxE '(password|kbdinteractive)authentication=yes' <<<"$v" || ouvertes="${ouvertes:-les mots de passe sont acceptés}"
			if [ -n "$ouvertes" ] && grep -qxE '(password|kbdinteractive)authentication=yes' <<<"$v"; then
				noter attention "SSH du serveur" "$ouvertes : un mot de passe se devine ou se vole, une clé non" "$outil"
			else
				noter ok "SSH du serveur" "connexion par clé seulement"
			fi
		fi
	fi
	if command -v unattended-upgrade >/dev/null &&
		grep -q '"[1-9][0-9]*"' <<<"$(apt-config dump APT::Periodic::Unattended-Upgrade 2>/dev/null)"; then
		noter ok "Correctifs automatiques" "les correctifs de sécurité d'Ubuntu s'installent seuls"
	else
		noter info "Correctifs automatiques" "désactivés : les correctifs de sécurité d'Ubuntu attendent une intervention" "$outil"
	fi
}

# resout NOM : 0 si le DNS connaît ce nom, 1 sinon, 2 si l'on ne peut pas le savoir. resolvectl parle à
# systemd-resolved par une socket : il marche aussi sous bastion-verifs.service, qui n'a pas de réseau.
resout() {
	command -v resolvectl >/dev/null && actif systemd-resolved || return 2
	timeout 10 resolvectl query --legend=no -4 "$1" >/dev/null 2>&1 || return 1
}

# Le nom du bastion, celui des consoles et celui d'un équipement, dans le DNS et dans le certificat.
adresses() {
	local nom n code absents="" outil="sudo $ICI/changer-nom.sh"
	# Absent après la première mise à jour vers la v0.10.0 : le script d'avant ne connaissait pas ce fichier.
	[ -e "$ICI/changer-nom.sh" ] || outil="installer changer-nom.sh : upgrade.md, « Depuis une version d'avant la v0.10.0 »"
	nom="$(reglage BASTION_HOST "")"
	if [ -z "$nom" ] || ipv4 "$nom"; then
		noter info "Nom du bastion" "installé avec une adresse IP : consoles web et clés FIDO2 indisponibles" "Donner un nom : $outil"
		return
	fi
	for n in "$nom" "console.$nom" "c1.console.$nom"; do
		code=0
		resout "$n" || code=$?
		[ "$code" != 2 ] || break
		[ "$code" = 0 ] || absents+="${absents:+, }${n/#c1./*.}"
	done
	if [ "$code" = 2 ]; then
		noter info "Nom du bastion" "$nom ; le DNS de ce serveur n'est pas tenu par systemd-resolved, noms non contrôlés"
	elif [ -n "$absents" ]; then
		noter attention "Nom du bastion" "absents du DNS, vus de ce serveur : $absents" "Créer ces enregistrements dans le DNS, de type A, vers l'adresse de ce serveur"
	else
		noter ok "Nom du bastion" "$nom, console.$nom et *.console.$nom sont dans le DNS"
	fi
	if certificat_couvre "$SECRETS/tls/cert.pem" "$nom"; then
		noter ok "Noms du certificat" "le certificat couvre le portail et les consoles web"
	else
		noter attention "Noms du certificat" "il ne couvre pas à la fois $nom, console.$nom et *.console.$nom" \
			"Certificat auto-signé : $outil, en gardant le même nom. Sinon, en demander un pour ces trois noms"
	fi
}

versions() {
	local cause
	if [ -f "$SECRETS/signataires-autorises" ] && signataires_valables "$SECRETS/signataires-autorises"; then
		noter ok "Clé des versions" "les mises à jour signées peuvent être contrôlées"
	else
		noter attention "Clé des versions" "liste des signataires absente ou invalide : aucune mise à jour ne pourra être installée" "upgrade.md, section 1"
	fi
	if ! au_demarrage bastion-version-telecharger.timer; then
		noter info "Recherche sur GitHub" "désactivée : les nouvelles versions sont à suivre à la main" "Pour l'activer : upgrade.md, section 7"
	elif systemctl is-failed --quiet bastion-version-telecharger.service; then
		cause="$(journalctl -u bastion-version-telecharger -n 30 -o cat 2>/dev/null | sed -n 's/^ERREUR : //p' | tail -n 1)" || cause=""
		noter attention "Recherche sur GitHub" "la dernière a échoué${cause:+ : ${cause:0:200}}" "sudo journalctl -u bastion-version-telecharger"
	else
		noter ok "Recherche sur GitHub" "active, une fois par jour"
	fi
}

# Avant l'installation : le port du portail est libre, et la mémoire suffit aux deux services.
place_libre() {
	local occupant memoire
	occupant="$(ss -Hltn 'sport = :443' 2>/dev/null)" || occupant=""
	if [ -z "$occupant" ] || actif bastion-portal; then
		noter ok "Port 443" "libre pour le portail"
	else
		noter defaut "Port 443" "déjà pris par un autre programme" "Le trouver : sudo ss -ltnp 'sport = :443'"
	fi
	memoire=$(($(awk '/^MemTotal:/ { print $2 }' /proc/meminfo) / 1024))
	if [ "$memoire" -lt 1900 ]; then
		noter attention "Mémoire" "$memoire Mio" "Les deux services peuvent en prendre 1,5 Gio : prévoir 2 Gio ou plus"
	else
		noter ok "Mémoire" "$memoire Mio"
	fi
}

principal() {
	local prerequis=0 neuf
	case "${1:-}" in
	'') ;;
	--prerequis) prerequis=1 ;;
	--json) MODE=json ;;
	*)
		sed -n '2,8s/^# \{0,1\}//p' "$0" >&2
		exit 2
		;;
	esac
	ICI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
	# shellcheck source=deploy/scripts/lib-maj.sh
	. "$ICI/lib-maj.sh"
	[ "$(id -u)" = 0 ] || [ -n "$RACINE" ] || {
		echo "ERREUR : à lancer en root (sudo)" >&2
		exit 1
	}
	LISTE="$ICI/dependances"
	[ -f "$LISTE" ] || LISTE="$ICI/../dependances" # depuis l'archive

	systeme
	dependances
	heure
	if [ "$prerequis" = 1 ]; then
		disque "$RACINE/var/lib"
		place_libre
	else
		services
		disque "$DATA"
		secrets
		sauvegarde
		adresses
		parefeu
		exposition
		versions
	fi

	if [ "$MODE" = json ]; then
		neuf="$(mktemp "${SORTIE%/*}/.etat.XXXXXX")"
		printf '{"calcule":%d,"points":[%s]}\n' "$(date +%s)" "$RESULTAT" >"$neuf"
		chmod 0644 "$neuf"
		mv -T "$neuf" "$SORTIE"
		return
	fi
	[ "$DEFAUTS" = 0 ] || {
		printf '%d point(s) à corriger.\n' "$DEFAUTS"
		return 1
	}
	echo "Rien à corriger."
}

principal "$@"
