#!/usr/bin/env bash
# Traite une demande de mise à jour faite depuis le portail. Lancé en root par
# bastion-version-installer.service quand la passerelle dépose une demande. Ne sert que si
# l'administrateur l'a activé : docs/procedures/upgrade.md, section 7.
#
# Rien de ce que contient la demande n'est cru, sauf un numéro de version de forme exacte. Tout le
# reste (signature, version plus récente, sauvegarde, retour arrière) est l'affaire de
# mettre-a-jour.sh, comme pour une mise à jour lancée à la main.
set -euo pipefail
umask 022

# Racine de remplacement, pour deploy/scripts/test-maj.sh uniquement. Vide sur un vrai serveur.
RACINE="${BASTION_RACINE_ESSAI:-}"
PREFIX="$RACINE/opt/bastion"
DEMANDE="$RACINE/run/bastion-maj/demande.json"
ETAT="$RACINE/var/lib/vigilium-maj/resultat.json"
DEPOT="$RACINE/var/lib/vigilium-maj/depot"

# champ NOM : valeur d'un champ texte de la demande, ou rien.
champ() { sed -nE "s/.*\"$1\":\"([^\"]*)\".*/\1/p" <<<"$CONTENU" | head -n 1; }

# inscrire ETAT FIN [MESSAGE] : l'avancement lu par la page « Mise à jour ».
inscrire() {
	local neuf
	neuf="$(mktemp "${ETAT%/*}/.resultat.XXXXXX")"
	printf '{"version":"%s","etat":"%s","message":"%s","demandeur":"%s","debut":%d,"fin":%d}\n' \
		"$version" "$1" "$(json "${3:-}")" "$demandeur" "$debut" "$2" >"$neuf"
	chmod 0644 "$neuf"
	mv -T "$neuf" "$ETAT"
}

principal() {
	local version demandeur debut dossier sortie code message="" etat
	CONTENU=""
	# Le dossier appartient à la passerelle : ni lien, ni tube, ni fichier géant.
	if [ -f "$DEMANDE" ] && [ ! -L "$DEMANDE" ]; then
		CONTENU="$(timeout 5 head -c 1024 -- "$DEMANDE" | tr -d '\000')" || CONTENU=""
	fi
	# Retirée avant tout : une demande ne sert qu'une fois, même si la suite échoue.
	rm -rf -- "$DEMANDE"
	[ -n "$CONTENU" ] || {
		echo "ERREUR : demande vide ou illisible, ignorée" >&2
		exit 1
	}

	# shellcheck source=deploy/scripts/lib-maj.sh
	. "$PREFIX/lib-maj.sh"
	version="$(champ version)"
	demandeur="$(champ demandeur)"
	[[ "$demandeur" =~ ^[a-z0-9][a-z0-9._-]{1,31}$ ]] || demandeur=inconnu
	version_archive "vigilium-$version-linux-amd64.tar.gz" >/dev/null || {
		echo "ERREUR : numéro de version refusé, demande ignorée" >&2
		exit 1
	}
	debut="$(date +%s)"
	dossier="$DEPOT/$version"
	install -d -m 0755 "${ETAT%/*}"
	printf 'Mise à jour vers %s demandée depuis le portail par %s\n' "$version" "$demandeur"
	inscrire en_cours 0

	# Arrêt demandé par systemd : on attend que mettre-a-jour.sh finisse son retour arrière. « : » et
	# non « '' » : un signal ignoré le serait aussi par lui.
	trap : INT TERM HUP
	sortie="$(mktemp)"
	code=0
	# Même confirmation qu'au clavier : le numéro que la personne a validé avec son code TOTP.
	printf '%s\n' "$version" | "$PREFIX/mettre-a-jour.sh" "$dossier/vigilium-$version-linux-amd64.tar.gz" >"$sortie" 2>&1 || code=$?
	cat "$sortie"

	case "$code" in
	0) etat=reussie ;;
	4) etat=annulee ;;
	5) etat=manuel ;;
	*) etat=refusee ;;
	esac
	if [ "$code" = 0 ]; then
		# La seule ligne qui demande une action de l'administrateur.
		message="$(sed -n 's/^== \(À FAIRE : .*\)$/\1/p' "$sortie" | head -n 1)"
	else
		message="$(sed -n 's/^ERREUR : //p' "$sortie" | head -n 1)"
		# Sans cause annoncée avant le retour arrière, le script a été arrêté de l'extérieur.
		case "$message" in "échec : "* | "abandon avant "*) message="installation interrompue" ;; esac
	fi
	rm -f -- "$sortie"
	inscrire "$etat" "$(date +%s)" "${message:0:300}"
	exit "$code"
}

# L'appel est en dernière ligne : bash a tout lu avant que la mise à jour ne remplace ce fichier.
principal "$@"
