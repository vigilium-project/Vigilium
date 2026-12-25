#!/usr/bin/env bash
# Cherche une nouvelle version sur GitHub, la télécharge et la contrôle. N'installe RIEN.
#
# Lancé par bastion-version-telecharger.service, sous un compte sans droit et sans jeton GitHub. Ne
# sert que si l'administrateur l'a activé : docs/procedures/upgrade.md, section 7. Le contrôle fait ici
# évite de proposer une version douteuse ; celui qui compte est refait en root par mettre-a-jour.sh.
set -euo pipefail
umask 022

# Racine de remplacement, pour deploy/scripts/test-maj.sh uniquement. Vide sur un vrai serveur.
RACINE="${BASTION_RACINE_ESSAI:-}"
PREFIX="$RACINE/opt/bastion"
DEPOT="$RACINE/var/lib/vigilium-maj/depot"
PUBLICATIONS=https://github.com/vigilium-project/Vigilium/releases
TRAVAIL=""

arreter() {
	printf 'ERREUR : %s\n' "$*" >&2
	exit 1
}

# HTTPS exigé, redirections comprises ; taille et durée bornées.
telecharger() {
	curl -fsS --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 2 --connect-timeout 20 \
		--max-time 900 --max-filesize 209715200 "$@"
}

# annoncer VERSION PUBLIEE : écrit disponible.json d'un seul coup, à l'heure de ce contrôle.
annoncer() {
	printf '{"version":"%s","publiee":%d,"controle":%d}\n' "$1" "$2" "$(date +%s)" >"$TRAVAIL/disponible.json"
	mv -T "$TRAVAIL/disponible.json" "$DEPOT/disponible.json"
}

# garder VERSION : retire les autres versions téléchargées.
garder() {
	local d
	for d in "$DEPOT"/v*; do
		if [ -d "$d" ] && [ "${d##*/}" != "$1" ]; then rm -rf -- "$d"; fi
	done
}

# controlee DOSSIER NOM : signature d'abord, empreinte ensuite.
controlee() {
	[ -f "$1/$2" ] && [ -f "$1/SHA256SUMS" ] && [ -f "$1/SHA256SUMS.sig" ] &&
		verifier_signature "$SIGNATAIRES" "$1/SHA256SUMS" "$1/SHA256SUMS.sig" &&
		verifier_empreinte "$1" "$2"
}

principal() {
	local ici adresse version installee nom f
	ici="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
	# shellcheck source=deploy/scripts/lib-maj.sh
	. "$ici/lib-maj.sh"

	# /etc/bastion n'est lisible que par root : systemd remet une copie de la liste au service.
	SIGNATAIRES="${CREDENTIALS_DIRECTORY:?à lancer par bastion-version-telecharger.service}/signataires"
	signataires_valables "$SIGNATAIRES" || arreter "la liste des signataires est vide ou contient une ligne inattendue"

	TRAVAIL="$(mktemp -d "$DEPOT/.travail.XXXXXX")"
	trap 'rm -rf -- "$TRAVAIL"' EXIT

	# « latest » renvoie vers la dernière version publiée, hors brouillons et versions d'essai.
	# On suit les renvois jusqu'au bout, et sans regarder la casse : GitHub ne la distingue pas dans le
	# nom d'un dépôt.
	adresse="$(telecharger -L -o /dev/null -w '%{url_effective}' "$PUBLICATIONS/latest")" ||
		arreter "GitHub ne répond pas : réseau, pare-feu, ou dépôt non public"
	version=""
	if [[ "${adresse,,}" == "${PUBLICATIONS,,}/tag/"* ]]; then
		version="${adresse:$((${#PUBLICATIONS} + 5))}"
	fi
	nom="vigilium-$version-linux-amd64.tar.gz"
	version_archive "$nom" >/dev/null || arreter "aucune version publiée reconnue"

	installee="$("$PREFIX/bastion" version 2>/dev/null)" || installee=""
	if [[ "$installee" =~ ^${MOTIF_VERSION}$ ]] && ! plus_recente "$version" "$installee"; then
		annoncer "$installee" 0
		garder ""
		printf 'Version installée à jour : %s\n' "$installee"
		return
	fi

	if ! controlee "$DEPOT/$version" "$nom"; then
		mkdir "$TRAVAIL/$version"
		for f in SHA256SUMS SHA256SUMS.sig "$nom"; do
			# -R garde la date de dépôt sur GitHub ; -L suit vers le serveur de fichiers de GitHub.
			telecharger -L -R -o "$TRAVAIL/$version/$f" "$PUBLICATIONS/download/$version/$f" ||
				arreter "téléchargement de $f impossible"
		done
		controlee "$TRAVAIL/$version" "$nom" ||
			arreter "$version n'est pas signée par une clé autorisée, ou l'archive est abîmée : version ignorée"
		rm -rf -- "${DEPOT:?}/$version"
		mv -T "$TRAVAIL/$version" "$DEPOT/$version"
	fi
	annoncer "$version" "$(stat -c %Y "$DEPOT/$version/SHA256SUMS.sig")"
	garder "$version"
	printf 'Version %s prête à installer, signature contrôlée\n' "$version"
}

principal "$@"
