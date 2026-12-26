#!/usr/bin/env bash
# Met à jour Vigilium vers une version publiée, ou revient à une version sauvegardée.
#
#   sudo /opt/bastion/mettre-a-jour.sh --derniere           cherche la dernière version, puis l'installe
#   sudo /opt/bastion/mettre-a-jour.sh --verifier vigilium-v1.2.3-linux-amd64.tar.gz
#   sudo /opt/bastion/mettre-a-jour.sh            vigilium-v1.2.3-linux-amd64.tar.gz
#   sudo /opt/bastion/mettre-a-jour.sh --revenir  /var/backups/bastion/AAAAMMJJ-HHMMSS
#
# --derniere fait télécharger la version par le compte sans privilège bastion-maj, puis suit le même chemin
# que les autres. Sinon, SHA256SUMS et SHA256SUMS.sig, publiés avec l'archive, doivent être dans le même dossier qu'elle.
#
# Toujours lancer la copie installée dans /opt/bastion, jamais celle d'une archive téléchargée :
# c'est ce script qui décide si l'archive est digne de confiance. Rien n'est extrait ni exécuté
# avant que la signature ne soit vérifiée avec /etc/bastion/signataires-autorises.
#
# Déroulé : signature et empreinte, système et dépendances, confirmation humaine, arrêt des services, sauvegarde, essai de
# la migration sur une copie de la base, installation, redémarrage, contrôles. Tout échec après
# l'arrêt des services, interruption au clavier comprise, remet l'ancienne version et l'ancienne
# base. Les secrets (clé du coffre, certificat) ne sont ni lus, ni copiés, ni modifiés.
#
# Codes de sortie : 0 réussite ; 1 refus, rien n'a changé ; 2 mauvais usage ; 3 abandon à la
# confirmation ; 4 échec, la version précédente tourne de nouveau ; 5 échec, intervention requise.
set -euo pipefail
umask 077

# Racine de remplacement, pour deploy/scripts/test-maj.sh uniquement. Vide sur un vrai serveur.
RACINE="${BASTION_RACINE_ESSAI:-}"
PREFIX="$RACINE/opt/bastion"
DATA="$RACINE/var/lib/bastion"
SAUVEGARDES="$RACINE/var/backups/bastion"
UNITS="$RACINE/etc/systemd/system"
SIGNATAIRES="$RACINE/etc/bastion/signataires-autorises"
SCRIPTS=(mettre-a-jour.sh lib-maj.sh maj-systeme.sh test-restauration.sh telecharger-version.sh installer-version.sh verifier-bastion.sh regler-heure.sh)
DEPOT="$RACINE/var/lib/vigilium-maj/depot" # versions téléchargées par telecharger-version.sh
LISTE=dependances # ce que demande la version installée, lu par verifier-bastion.sh

# Un écran fermé ou un « | tee » interrompu ne doit jamais arrêter le script en plein travail.
log() { printf '== %s\n' "$*" 2>/dev/null || true; }
err() { printf 'ERREUR : %s\n' "$*" >&2 2>/dev/null || true; }
arreter() {
	err "$*"
	exit 1
}
# Trace dans journald sous l'étiquette du bastion, donc aussi chez le collecteur distant.
tracer() { logger -t bastion -- "mise à jour : $*" 2>/dev/null || true; }

usage() {
	sed -n '2,9s/^# \{0,1\}//p' "$0" >&2
	exit 2
}

# ---------------------------------------------------------------------------- services et base

services_arreter() { systemctl stop bastion-portal bastion-gateway; }

# reglage NOM DEFAUT : valeur d'une variable du portail selon systemd, « systemctl edit » compris.
reglage() {
	local v
	v="$(systemctl show -p Environment --value bastion-portal | tr ' ' '\n' | sed -n "s/^$1=//p" | tail -n 1)"
	printf '%s\n' "${v:-$2}"
}

# Les deux services tournent et le portail répond en TLS sous son vrai nom, à son adresse d'écoute.
# « curl -k » : on se parle à soi-même, sur le serveur, pour savoir si le service répond. Aucun secret
# n'est envoyé, et le certificat, souvent interne, n'est pas jugé ici.
services_repondent() {
	local hote ecoute port adresse
	systemctl is-active --quiet bastion-gateway || return 1
	systemctl is-active --quiet bastion-portal || return 1
	hote="$(reglage BASTION_HOST localhost)"
	ecoute="$(reglage BASTION_LISTEN :443)"
	port="${ecoute##*:}"
	adresse="${ecoute%:*}"
	case "$adresse" in '' | 0.0.0.0 | '[::]') adresse=127.0.0.1 ;; esac
	curl -fsk --noproxy '*' --max-time 5 --resolve "$hote:$port:$adresse" "https://$hote:$port/login" -o /dev/null
}

# Démarre et attend une réponse, puis la redemande après un délai : un service qui démarre et
# s'arrête aussitôt ne doit pas passer pour sain.
services_demarrer() {
	systemctl start bastion-gateway || return 1
	systemctl start bastion-portal || return 1
	for _ in $(seq 20); do
		if services_repondent; then
			sleep "${BASTION_DELAI_ESSAI:-5}"
			# Code explicite : dans un trap, un « return » nu rend le code d'avant le trap.
			if services_repondent; then return 0; else return 1; fi
		fi
		sleep 1
	done
	return 1
}

# donnees_saines : les fichiers manipulés ici par root sont de vrais fichiers. Les services écrivent
# dans ce dossier : un portail compromis pourrait y laisser un lien vers la clé du coffre ou un fichier
# du système, que root écraserait en croyant écrire la base. À appeler services arrêtés.
donnees_saines() {
	local f
	for f in bastion.db bastion.db-wal bastion.db-shm bastion.db-journal etat.json; do
		if [ -L "$DATA/$f" ] || { [ -e "$DATA/$f" ] && [ ! -f "$DATA/$f" ]; }; then
			err "$DATA/$f n'est pas un fichier ordinaire : possible intrusion, à examiner"
			return 1
		fi
	done
}

# La base et ses fichiers annexes gardent le propriétaire de la base : créés par root, ils
# deviendraient illisibles pour les services.
proprietaire_base() {
	local f
	for f in "$DATA/bastion.db" "$DATA/bastion.db-wal" "$DATA/bastion.db-shm"; do
		[ -e "$f" ] || continue
		[ ! -L "$f" ] || return 1
		chown -h "$1" "$f" || return 1
		chmod "$2" "$f" || return 1
	done
}

# ------------------------------------------------------------------ sauvegarde et retour arrière

# sauvegarder DOSSIER BINAIRE : services arrêtés, copie tout ce que la mise à jour remplace.
# BINAIRE fait la copie de la base (l'ancien binaire peut ne pas connaître « backup »).
sauvegarder() {
	local f
	donnees_saines || return 1
	install -d -m 0700 "$1/unites" "$1/scripts" || return 1
	stat -c '%u:%g %a' "$DATA/bastion.db" >"$1/base.droits" || return 1
	# Sortie jetée : un programme Go meurt s'il écrit sur un affichage déjà coupé.
	BASTION_DATA="$DATA" "$2" backup "$1/bastion.db" >/dev/null || return 1
	# shellcheck disable=SC2046 # deux mots voulus : propriétaire et droits
	proprietaire_base $(cat "$1/base.droits") || return 1
	cp -p "$PREFIX/bastion" "$1/bastion" || return 1
	[ ! -e "$DATA/etat.json" ] || cp -p "$DATA/etat.json" "$1/etat.json" || return 1
	for f in "$UNITS"/bastion-*.service "$UNITS"/bastion-*.timer "$UNITS"/bastion-*.path; do
		[ ! -e "$f" ] || cp -p "$f" "$1/unites/" || return 1
	done
	for f in "${SCRIPTS[@]}" "$LISTE"; do
		[ ! -e "$PREFIX/$f" ] || cp -p "$PREFIX/$f" "$1/scripts/" || return 1
	done
	# Marque posée en dernier : sans elle, la sauvegarde est incomplète et ne sera pas restaurée.
	touch "$1/complete"
}

# restaurer DOSSIER ECARTEE : remet la sauvegarde DOSSIER. La base remplacée est déplacée dans
# ECARTEE, jamais effacée. Ses fichiers -wal et -shm partent avec elle : laissés en place, SQLite
# les rejouerait sur l'ancienne base et la corromprait.
restaurer() {
	local f neuve
	[ -e "$1/complete" ] || return 1
	services_arreter || return 1
	install -d -m 0700 "$2" || return 1
	# Tout est copié à côté avant de rien déplacer : un disque plein ne laisse pas une base à moitié.
	# Le nom est tiré au sort et le fichier créé par mktemp : aucun lien ne peut l'attendre. Un lien posé
	# à la place de la base est lui-même déplacé, sans être suivi.
	neuve="$(mktemp "$DATA/.retour.XXXXXX")" || return 1
	cp "$1/bastion.db" "$neuve" || return 1
	for f in "$DATA/bastion.db" "$DATA/bastion.db-wal" "$DATA/bastion.db-shm" "$DATA/bastion.db-journal"; do
		if [ -e "$f" ] || [ -L "$f" ]; then mv "$f" "$2/" || return 1; fi
	done
	mv -T "$neuve" "$DATA/bastion.db" || return 1
	# shellcheck disable=SC2046 # deux mots voulus : propriétaire et droits
	proprietaire_base $(cat "$1/base.droits") || return 1
	install -m 0755 "$1/bastion" "$PREFIX/bastion" || return 1
	rm -rf "$DATA/etat.json"
	[ ! -e "$1/etat.json" ] || cp -pT "$1/etat.json" "$DATA/etat.json" || return 1
	for f in "$1"/unites/*; do
		[ ! -e "$f" ] || cp -p "$f" "$UNITS/" || return 1
	done
	for f in "$1"/scripts/*; do
		[ ! -e "$f" ] || install -m "$(stat -c %a "$f")" "$f" "$PREFIX/${f##*/}" || return 1
	done
	systemctl daemon-reload || return 1
	services_demarrer
}

# ------------------------------------------------------------------------------- fin du script

# ETAPE dit ce qu'une sortie inattendue doit défaire :
#   avant     rien n'a été touché ;
#   arrete    les services sont arrêtés, rien n'est modifié : il suffit de les relancer ;
#   installe  l'installation a commencé : retour arrière complet ;
#   fini      succès, ou abandon voulu.
ETAPE=avant
TRAVAIL=""
SAUV=""
UNITES_AJOUTEES=""

a_la_sortie() {
	local code=$? u
	trap - EXIT
	trap '' INT TERM HUP # le retour arrière va jusqu'au bout
	set +e
	case "$ETAPE" in
	arrete)
		err "abandon avant toute modification : redémarrage de la version en place"
		code=5
		if services_demarrer; then
			code=4
			err "la version en place tourne de nouveau"
		else
			err "les services ne répondent pas : intervention manuelle requise (journalctl -t bastion)"
		fi
		tracer "abandonnée, aucune modification"
		;;
	installe)
		err "échec : RETOUR ARRIÈRE"
		code=5
		for u in $UNITES_AJOUTEES; do rm -f "$UNITS/$u"; done
		if restaurer "$SAUV" "$SAUV/base-ecartee"; then
			code=4
			err "retour arrière réussi : l'ancienne version tourne de nouveau. Sauvegarde : $SAUV"
			tracer "échec, retour arrière réussi"
		else
			err "RETOUR ARRIÈRE EN ÉCHEC : intervention manuelle requise. Sauvegarde : $SAUV"
			tracer "échec, RETOUR ARRIÈRE EN ÉCHEC"
		fi
		;;
	esac
	[ -z "$TRAVAIL" ] || rm -rf "$TRAVAIL"
	[ "$ETAPE" = fini ] || [ "$code" != 0 ] || code=1
	exit "$code"
}

confirmer() {
	local reponse
	# Une touche Entrée de trop, tapée après un collage, ne doit pas valoir abandon.
	[ ! -t 0 ] || while read -r -t 0.1 _; do :; done
	printf 'Taper %s pour continuer, autre chose pour abandonner : ' "$1"
	read -r reponse || reponse=""
	if [ "$reponse" != "$1" ]; then
		printf '\n'
		log "Abandon, rien n'a été modifié."
		ETAPE=fini
		exit 3
	fi
}

nouveau_dossier() {
	SAUV="$SAUVEGARDES/$(date +%Y%m%d-%H%M%S)"
	mkdir "$SAUV" || arreter "dossier de sauvegarde impossible à créer : $SAUV"
}

# ------------------------------------------------------------------------------------ actions

# chercher_derniere : fait télécharger la dernière version, et met le chemin de son archive dans CIBLE, ou rien
# si le serveur est à jour. Le service qui télécharge n'a aucun droit ici : mettre_a_jour refait les contrôles.
chercher_derniere() {
	local service=bastion-version-telecharger d cause
	systemctl cat "$service.service" >/dev/null 2>&1 || arreter "$service.service est absent : voir docs/procedures/upgrade.md, section 1"
	log "Recherche de la dernière version sur GitHub"
	if ! systemctl start "$service"; then
		cause="$(journalctl -u "$service" -n 30 -o cat 2>/dev/null | sed -n 's/^ERREUR : //p' | tail -n 1)" || cause=""
		arreter "recherche impossible${cause:+ : $cause}. Voir docs/procedures/upgrade.md, section 6"
	fi
	CIBLE=""
	for d in "$DEPOT"/v*; do
		[ ! -d "$d" ] || CIBLE="$d/vigilium-${d##*/}-linux-amd64.tar.gz"
	done
}

mettre_a_jour() {
	local archive="$1" verifier_seulement="$2" forcer="$3"
	local source nom version actuelle dossier f besoin libre essai systeme manque

	source="$(cd "$(dirname "$archive")" && pwd)"
	nom="$(basename "$archive")"
	version="$(version_archive "$nom")" || arreter "nom d'archive inattendu : $nom (attendu : vigilium-vX.Y.Z-linux-amd64.tar.gz)"
	for f in "$nom" SHA256SUMS SHA256SUMS.sig; do
		[ -f "$source/$f" ] || arreter "$f est absent de $source"
	done

	# La liste des clés de confiance ne doit pouvoir être changée que par root.
	[ -f "$SIGNATAIRES" ] || arreter "$SIGNATAIRES est absent : voir docs/procedures/upgrade.md, section 1"
	[ -z "$(find -L "$SIGNATAIRES" "${SIGNATAIRES%/*}" -maxdepth 0 \( -perm /022 -o ! -uid "$(id -u)" \))" ] ||
		arreter "$SIGNATAIRES et son dossier doivent appartenir à root et n'être modifiables que par lui"

	signataires_valables "$SIGNATAIRES" ||
		arreter "$SIGNATAIRES est vide ou contient une ligne inattendue : le comparer à docs/procedures/upgrade.md, section 1"

	# Copie privée d'abord, contrôles ensuite : ce qui est contrôlé est exactement ce qui sera
	# installé, même si le dossier d'origine est modifié pendant ce temps.
	TRAVAIL="$(mktemp -d "$SAUVEGARDES/.travail.XXXXXX")"
	cp -- "$source/$nom" "$source/SHA256SUMS" "$source/SHA256SUMS.sig" "$TRAVAIL/"

	log "Signature et empreinte"
	verifier_signature "$SIGNATAIRES" "$TRAVAIL/SHA256SUMS" "$TRAVAIL/SHA256SUMS.sig" ||
		arreter "signature refusée : cette version n'est pas signée par une clé autorisée. NE PAS L'INSTALLER"
	verifier_empreinte "$TRAVAIL" "$nom" ||
		arreter "empreinte refusée : l'archive ne correspond pas à SHA256SUMS. NE PAS L'INSTALLER"
	log "Archive authentique : signée par une clé autorisée, empreinte conforme"

	tar -xzf "$TRAVAIL/$nom" -C "$TRAVAIL" --no-same-owner
	dossier="$TRAVAIL/vigilium-$version"
	[ "$("$dossier/bastion" version)" = "$version" ] || arreter "le binaire livré n'annonce pas la version $version"

	# Un binaire d'avant les versions numérotées ne connaît pas « version ».
	actuelle="$("$PREFIX/bastion" version 2>/dev/null)" || actuelle=inconnue
	[[ "$actuelle" =~ ^${MOTIF_VERSION}$ ]] || actuelle=inconnue
	log "Version installée : $actuelle ; version proposée : $version"
	if [ "$actuelle" != inconnue ] && ! plus_recente "$version" "$actuelle" && [ "$forcer" = 0 ]; then
		arreter "$version n'est pas plus récente que $actuelle. Une version signée plus ancienne peut remettre une faille corrigée ; --forcer si c'est voulu"
	fi

	# La liste vient de l'archive, donc de la version à installer : une nouvelle dépendance se voit avant
	# l'arrêt des services, pas après.
	log "Système et dépendances demandés par $version"
	[ -f "$dossier/deploy/$LISTE" ] || arreter "l'archive ne contient pas la liste des dépendances"
	if ! systeme="$(systeme_essaye "$dossier/deploy/$LISTE" "$RACINE/etc/os-release")"; then
		[ "$forcer" = 1 ] || arreter "$version n'a pas été essayée sur ce système ($systeme) ; --forcer pour passer outre"
		log "ATTENTION : $version n'a pas été essayée sur ce système ($systeme)"
	fi
	manque="$(dependances_manquantes "$dossier/deploy/$LISTE")" ||
		arreter "dépendances à corriger d'abord : ${manque//$'\n'/ ; }"
	log "Tout est présent, dans une version suffisante ($systeme)"

	if [ "$verifier_seulement" = 1 ]; then
		log "Contrôle seul : rien n'a été modifié."
		ETAPE=fini
		return
	fi

	# Place : sauvegarde de la base, copie d'essai, base écartée en cas de retour, et une marge.
	besoin=$(($(du -k "$DATA/bastion.db" | cut -f 1) * 4 + 204800))
	for f in "$DATA" "$SAUVEGARDES" "$PREFIX"; do
		libre="$(df -Pk "$f" | awk 'NR == 2 { print $4 }')"
		[ "$libre" -ge "$besoin" ] || arreter "espace insuffisant pour $f : $((libre / 1024)) Mio libres, $((besoin / 1024)) requis"
	done

	log "Les sessions en cours seront coupées."
	confirmer "$version"

	nouveau_dossier
	tracer "début, $actuelle vers $version"
	log "Arrêt des services"
	ETAPE=arrete
	services_arreter

	log "Sauvegarde dans $SAUV"
	sauvegarder "$SAUV" "$dossier/bastion" || arreter "sauvegarde impossible"

	# La migration est d'abord jouée sur une copie : une base que la nouvelle version ne sait pas
	# reprendre, ou un journal d'audit déjà rompu, arrête tout avant la moindre modification.
	log "Essai de la migration et contrôle du journal d'audit, sur une copie de la base"
	mkdir "$TRAVAIL/essai"
	cp "$SAUV/bastion.db" "$TRAVAIL/essai/bastion.db"
	essai="$(BASTION_DATA="$TRAVAIL/essai" "$dossier/bastion" audit-verify 2>&1)" || {
		err "$essai"
		arreter "la nouvelle version refuse la base, ou le journal d'audit est rompu (à examiner avant toute mise à jour)"
	}
	log "$essai"

	log "Installation"
	ETAPE=installe
	install -m 0755 "$dossier/bastion" "$PREFIX/bastion"
	install -m 0644 "$dossier/INSTALLATION.md" "$PREFIX/INSTALLATION.md"
	for f in "${SCRIPTS[@]}"; do install -m 0755 "$dossier/deploy/scripts/$f" "$PREFIX/$f"; done
	install -m 0644 "$dossier/deploy/$LISTE" "$PREFIX/$LISTE"
	installer_unites "$dossier/deploy/systemd" "$UNITS"
	systemctl daemon-reload
	# Écrit avant le redémarrage : ensuite, les services pourraient remplacer le fichier sous nos pieds.
	printf '{"version":"%s","installe":%d}\n' "$version" "$(date +%s)" >"$TRAVAIL/etat.json"
	install -T -m 0644 "$TRAVAIL/etat.json" "$DATA/etat.json"

	log "Redémarrage et contrôles (la base est migrée par la passerelle)"
	services_demarrer || arreter "les services ne répondent pas avec $version"

	ETAPE=fini
	tracer "réussie, $actuelle vers $version"
	"$PREFIX/verifier-bastion.sh" || log "Des points sont à corriger sur ce serveur, indépendamment de la mise à jour."
	log "Mise à jour réussie : $version. Sauvegarde conservée : $SAUV"
	log "Pour revenir en arrière : sudo $PREFIX/mettre-a-jour.sh --revenir $SAUV"
	if [ -n "$UNITES_CHANGEES" ]; then
		mkdir -p "$SAUV/unites-livrees"
		for f in $UNITES_CHANGEES; do cp "$dossier/deploy/systemd/$f" "$SAUV/unites-livrees/"; done
		log "À FAIRE : unités systemd différentes de celles en place, laissées telles quelles : $UNITES_CHANGEES"
		log "Comparer avec $SAUV/unites-livrees et reporter les nouveautés par « systemctl edit »."
	fi
	if ! cmp -s "$dossier/deploy/signataires-autorises" "$SIGNATAIRES"; then
		log "NOTE : la liste des signataires livrée diffère de celle du serveur, qui n'a pas été changée."
	fi
}

revenir() {
	local ancienne version
	ancienne="$(realpath -e -- "$1" 2>/dev/null)" || arreter "dossier de sauvegarde introuvable : $1"
	# Une sauvegarde contient un binaire que root va lancer : seules celles que ce script a faites
	# lui-même, dans un dossier réservé à root, sont acceptées.
	if [ "${ancienne%/*}" != "$(realpath -e "$SAUVEGARDES")" ] || [ "$(stat -c %u "$ancienne")" != "$(id -u)" ]; then
		arreter "$ancienne n'est pas une sauvegarde de $SAUVEGARDES"
	fi
	[ -e "$ancienne/complete" ] || arreter "$ancienne n'est pas une sauvegarde complète"
	version="$("$ancienne/bastion" version 2>/dev/null)" || version="d'avant les versions numérotées"
	log "Retour à la version $version, sauvegardée dans $ancienne"
	log "ATTENTION : tout ce qui a été enregistré depuis dans la base (comptes, droits, journal d'audit) quittera la base active."
	log "La base actuelle sera conservée dans une nouvelle sauvegarde."
	confirmer REVENIR
	nouveau_dossier
	tracer "retour demandé vers la sauvegarde ${ancienne##*/}"
	ETAPE=arrete
	services_arreter
	sauvegarder "$SAUV" "$PREFIX/bastion" || arreter "sauvegarde de l'état actuel impossible"
	ETAPE=installe
	restaurer "$ancienne" "$SAUV/base-remplacee" || arreter "restauration impossible"
	ETAPE=fini
	tracer "retour réussi vers la sauvegarde ${ancienne##*/}"
	log "Retour arrière réussi. État précédent conservé dans $SAUV"
}

principal() {
	local mode=installer forcer=0 cible="" derniere=0 ici outil
	while [ $# -gt 0 ]; do
		case "$1" in
		--derniere) derniere=1 ;;
		--verifier) mode=verifier ;;
		--revenir) mode=revenir ;;
		--forcer) forcer=1 ;;
		-*) usage ;;
		*)
			[ -z "$cible" ] || usage
			cible="$1"
			;;
		esac
		shift
	done
	if [ "$derniere" = 1 ]; then
		if [ -n "$cible" ] || [ "$mode" = revenir ]; then usage; fi
	else
		[ -n "$cible" ] || usage
	fi

	ici="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
	# shellcheck source=deploy/scripts/lib-maj.sh
	. "$ici/lib-maj.sh"
	[ "$(id -u)" = 0 ] || [ -n "$RACINE" ] || arreter "à lancer en root (sudo)"
	for outil in systemctl ssh-keygen sha256sum tar curl flock; do
		command -v "$outil" >/dev/null || arreter "$outil est requis"
	done
	if [ ! -x "$PREFIX/bastion" ] || [ ! -f "$DATA/bastion.db" ]; then
		arreter "aucune installation à mettre à jour : pour une première installation, suivre INSTALLATION.md"
	fi

	install -d -m 0700 "$SAUVEGARDES"
	exec 9>"$SAUVEGARDES/.verrou"
	flock -n 9 || arreter "une autre mise à jour est en cours"
	trap '' PIPE
	trap a_la_sortie EXIT
	trap 'exit 130' INT TERM HUP

	if [ "$derniere" = 1 ]; then
		chercher_derniere
		cible="$CIBLE"
		if [ -z "$cible" ]; then
			log "Vigilium est à jour : $("$PREFIX/bastion" version) est la dernière version publiée."
			ETAPE=fini
			exit 0
		fi
	fi

	case "$mode" in
	installer) mettre_a_jour "$cible" 0 "$forcer" ;;
	verifier) mettre_a_jour "$cible" 1 "$forcer" ;;
	revenir) revenir "$cible" ;;
	esac
}

# Tout est dans des fonctions et l'appel est en dernière ligne : bash a lu le script en entier avant
# de commencer, donc l'installation peut remplacer ce fichier pendant qu'il s'exécute.
principal "$@"
