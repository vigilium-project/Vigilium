#!/usr/bin/env bash
# Change le nom du bastion. Avec le même nom, refait le certificat auto-signé pour qu'il couvre chaque équipement.
#
#   sudo /opt/bastion/changer-nom.sh                       pose la question
#   sudo /opt/bastion/changer-nom.sh bastion.exemple.lan   nom complet, en minuscules
#
# Le portail redémarre : les sessions en cours sont coupées. L'ancien certificat et l'ancien réglage sont gardés dans
# /etc/bastion/avant-nom-DATE. Tout échec les remet. Un certificat fourni par une autorité (donc pas créé par
# Vigilium) n'est remplacé qu'après confirmation, et seulement s'il ne couvre pas les adresses demandées.
#
# Codes de sortie : 0 réussite ; 1 refus ou échec, l'ancien nom fonctionne ; 2 mauvais usage ;
# 5 échec, le portail ne répond pas non plus avec l'ancien nom.
set -euo pipefail
umask 077

# Racine de remplacement, pour deploy/scripts/test-maj.sh uniquement. Vide sur un vrai serveur.
RACINE="${BASTION_RACINE_ESSAI:-}"
SECRETS="$RACINE/etc/bastion"
TLS="$SECRETS/tls"
REPONSES="$SECRETS/installation.conf"
SURCHARGE="$RACINE/etc/systemd/system/bastion-portal.service.d/installation.conf"
VERROU="$RACINE/var/backups/bastion/.verrou" # celui de mettre-a-jour.sh
SAUVE=""
MODIFIE=0

arreter() {
	printf 'ERREUR : %s\n' "$*" >&2
	exit 1
}

# attendre_portail [CERTIFICAT] : laisse au portail le temps de démarrer.
attendre_portail() {
	for _ in $(seq "${BASTION_DELAI_ESSAI:-30}"); do
		if portail_repond "$@"; then return 0; fi
		sleep 1
	done
	return 1
}

# remettre : le certificat, le réglage et les réponses d'avant.
remettre() {
	cp -pT --remove-destination "$SAUVE/tls/key.pem" "$TLS/key.pem" && cp -pT --remove-destination "$SAUVE/tls/cert.pem" "$TLS/cert.pem" || return 1
	if [ -e "$SAUVE/portail.conf" ]; then cp -pT "$SAUVE/portail.conf" "$SURCHARGE"; else rm -f -- "$SURCHARGE"; fi
	[ ! -e "$SAUVE/installation.conf" ] || cp -pT "$SAUVE/installation.conf" "$REPONSES"
	systemctl daemon-reload
	systemctl restart bastion-portal
	attendre_portail
}

# Appelée à toute sortie du script, interruption comprise.
fin() {
	local code=$?
	trap '' INT TERM HUP
	set +e
	if [ "$MODIFIE" = 1 ]; then
		if remettre; then
			echo "L'ancien nom et l'ancien certificat sont remis : le portail répond." >&2
		else
			echo "RETOUR ARRIÈRE EN ÉCHEC : le portail ne répond pas. Voir journalctl -t bastion, et la copie $SAUVE" >&2
			code=5
		fi
	fi
	exit "$code"
}

principal() {
	local ici ancien nom neuf refaire=1
	ici="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
	# shellcheck source=deploy/scripts/lib-maj.sh
	. "$ici/lib-maj.sh"
	case "${1:-}" in -*) set -- a b ;; esac
	[ $# -le 1 ] || {
		sed -n '2,5s/^# \{0,1\}//p' "$0" >&2
		exit 2
	}
	[ "$(id -u)" = 0 ] || [ -n "$RACINE" ] || arreter "à lancer en root (sudo)"
	if [ ! -s "$TLS/cert.pem" ] || [ ! -s "$TLS/key.pem" ]; then
		arreter "certificat introuvable dans $TLS : Vigilium n'est pas installé ici"
	fi
	install -d -m 0700 "${VERROU%/*}"
	exec 9>"$VERROU"
	flock -n 9 || arreter "une mise à jour est en cours"
	ancien="$(reglage BASTION_HOST "")"
	[ -n "$ancien" ] || arreter "le nom actuel est illisible : systemctl cat bastion-portal"

	if [ $# = 1 ]; then
		nom="${1,,}"
	else
		echo "Nom actuel : $ancien"
		nom="$ancien"
		nom_dns "$nom" || nom="$(nom_propose "$(domaine_du_serveur "$RACINE/etc/resolv.conf")")"
		demander "Nom du bastion" "$nom"
		nom="${REPONSE,,}"
	fi
	nom_dns "$nom" || arreter "« $nom » n'est pas un nom complet comme bastion.exemple.lan"

	! certificat_couvre "$TLS/cert.pem" "$nom" || refaire=0
	if [ "$nom" = "$ancien" ] && [ "$refaire" = 0 ]; then
		echo "Rien à changer : le certificat couvre déjà $nom, console.$nom et *.console.$nom."
		conseil_dns "$nom" "$(adresse_serveur)"
		return
	fi
	if [ "$nom" != "$ancien" ]; then
		echo
		echo "Le bastion passera de $ancien à $nom."
		! nom_dns "$ancien" || cat <<FIN
ATTENTION : une clé de sécurité FIDO2 est liée au nom du site. Celles enregistrées sous $ancien
ne fonctionneront plus : chacun se connectera avec son code TOTP, puis enregistrera sa clé de nouveau.
FIN
	fi
	echo "Le portail va redémarrer : les sessions en cours seront coupées."
	if [ "$refaire" = 1 ] && ! certificat_autosigne "$TLS/cert.pem"; then
		cat <<FIN

ATTENTION : le certificat en place n'a pas été créé par Vigilium, et il ne couvre pas toutes ces adresses :
  $nom, console.$nom, *.console.$nom
Mieux vaut demander à l'autorité qui l'a fourni un certificat pour ces trois noms. Le remplacer par un
certificat auto-signé fera réapparaître l'avertissement des navigateurs.
FIN
		continuer "Le remplacer quand même ?" REMPLACER || arreter "certificat gardé, rien n'a été changé"
	else
		continuer "Changer maintenant ?" || arreter "abandon, rien n'a été changé"
	fi

	SAUVE="$SECRETS/avant-nom-$(date +%Y%m%d-%H%M%S)"
	mkdir -m 0700 "$SAUVE" || arreter "copie de sécurité impossible"
	cp -a "$TLS" "$SAUVE/tls"
	[ ! -e "$SURCHARGE" ] || cp -p "$SURCHARGE" "$SAUVE/portail.conf"
	[ ! -e "$REPONSES" ] || cp -p "$REPONSES" "$SAUVE/installation.conf"
	neuf="$SAUVE/neuf"
	if [ "$refaire" = 1 ]; then
		mkdir "$neuf"
		creer_certificat "$nom" "$neuf" || arreter "certificat impossible à créer. Rien n'a été changé"
		certificat_couvre "$neuf/cert.pem" "$nom" || arreter "certificat créé inutilisable. Rien n'a été changé"
	fi

	trap fin EXIT
	trap 'exit 1' INT TERM HUP
	trap '' PIPE
	MODIFIE=1
	if [ "$refaire" = 1 ]; then
		mv -T "$neuf/key.pem" "$TLS/key.pem"
		mv -T "$neuf/cert.pem" "$TLS/cert.pem"
		rmdir "$neuf"
	fi
	(
		umask 022
		mkdir -p "${SURCHARGE%/*}"
		touch "$SURCHARGE"
	)
	# Les autres lignes de la surcharge sont gardées.
	if grep -q '^Environment=BASTION_HOST=' "$SURCHARGE"; then
		sed -i "s/^Environment=BASTION_HOST=.*/Environment=BASTION_HOST=$nom/" "$SURCHARGE"
	else
		printf '[Service]\nEnvironment=BASTION_HOST=%s\n' "$nom" >>"$SURCHARGE"
	fi
	[ ! -e "$REPONSES" ] || sed -i "s/^NOM=.*/NOM=$nom/" "$REPONSES"
	systemctl daemon-reload
	[ "$(reglage BASTION_HOST "")" = "$nom" ] ||
		arreter "un autre réglage impose BASTION_HOST : le retirer d'abord (systemctl cat bastion-portal)"
	systemctl restart bastion-portal || arreter "le portail ne démarre pas avec ce nom"
	if [ "$refaire" = 1 ]; then
		attendre_portail "$TLS/cert.pem" || arreter "le portail ne répond pas avec ce nom et ce certificat"
	else
		attendre_portail || arreter "le portail ne répond pas avec ce nom"
	fi
	MODIFIE=0
	logger -t bastion -- "nom du bastion : $ancien vers $nom, certificat $([ "$refaire" = 1 ] && echo refait || echo gardé)" 2>/dev/null || true
	systemctl start bastion-verifs 2>/dev/null || true

	printf '\nRÉUSSI : ouvrir https://%s\n' "$nom"
	echo " Empreinte SHA-256 du certificat : $(empreinte_certificat "$TLS/cert.pem")"
	echo " Ancien certificat et ancien réglage gardés dans $SAUVE"
	[ -z "$(reglage BASTION_WEBAUTHN_RPID "")$(reglage BASTION_WEBAUTHN_ORIGINS "")" ] ||
		echo " BASTION_WEBAUTHN_RPID ou BASTION_WEBAUTHN_ORIGINS est réglé à part : à revoir pour ce nom."
	echo
	conseil_dns "$nom" "$(adresse_serveur)"
}

principal "$@"
