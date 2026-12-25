# shellcheck shell=bash
# Fonctions de la mise à jour de Vigilium, chargées par deploy/scripts/mettre-a-jour.sh et vérifiées par
# deploy/scripts/test-maj.sh. Aucune action au chargement : uniquement des définitions.

# Nom unique du signataire et domaine de signature : une signature faite avec la même clé pour un
# autre usage (un commit, un courriel) n'est pas acceptée pour une version.
SIGNATAIRE=vigilium-release

# Forme acceptée pour une version : v1.2.3, ou v1.2.3-rc.1 pour une version d'essai.
MOTIF_VERSION='v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(alpha|beta|rc)\.(0|[1-9][0-9]*))?'

# version_archive NOM : écrit la version portée par un nom d'archive, ou échoue si le nom n'est pas
# exactement celui d'une archive publiée.
version_archive() {
	[[ "$1" =~ ^vigilium-(${MOTIF_VERSION})-linux-amd64\.tar\.gz$ ]] || return 1
	printf '%s\n' "${BASH_REMATCH[1]}"
}

# plus_recente A B : vrai si la version A est strictement plus récente que B. Une version d'essai
# (v1.2.0-rc.1) précède la version finale (v1.2.0) : « ~ » se classe avant tout dans sort -V.
plus_recente() {
	[ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "${1/-/\~}" "${2/-/\~}" | LC_ALL=C sort -V | tail -n 1)" = "${1/-/\~}" ]
}

# signataires_valables FICHIER : vrai si la liste contient au moins une clé, et rien d'autre que des
# lignes de la forme prévue. OpenSSH accepterait aussi « * ssh-ed25519 ... », qui autorise une clé sous
# tous les noms : une telle ligne passerait inaperçue de qui cherche « vigilium-release ».
signataires_valables() {
	local cles
	cles="$(grep -vE '^[[:space:]]*(#|$)' "$1")" || return 1
	! grep -qvE "^$SIGNATAIRE namespaces=\"$SIGNATAIRE\" ssh-ed25519 [A-Za-z0-9+/]+=*( [A-Za-z0-9._-]+)?\$" <<<"$cles"
}

# verifier_signature SIGNATAIRES EMPREINTES SIGNATURE : vrai si SIGNATURE est une signature valable
# du fichier EMPREINTES par une clé listée dans SIGNATAIRES.
verifier_signature() {
	ssh-keygen -Y verify -f "$1" -I "$SIGNATAIRE" -n "$SIGNATAIRE" -s "$3" <"$2" >/dev/null 2>&1
}

# verifier_empreinte DOSSIER NOM : vrai si SHA256SUMS contient une seule ligne, pour le fichier NOM de
# DOSSIER, avec la bonne empreinte. Une ligne de plus est un échec : elle ferait signer, en même temps
# que la version relue, une autre archive que personne n'a contrôlée.
verifier_empreinte() {
	local reelle
	reelle="$(sha256sum <"$1/$2")" || return 1
	printf '%s  %s\n' "${reelle%% *}" "$2" | cmp -s - "$1/SHA256SUMS"
}

# json TEXTE : une ligne courte, sans caractère de contrôle, prête à être mise entre guillemets.
json() { printf '%s' "$1" | tr '\n\t' '  ' | tr -d '\000-\037\177' | sed 's/\\/\\\\/g; s/"/\\"/g'; }

# version_outil OUTIL : premier numéro de version qu'annonce une commande, ou rien.
version_outil() {
	local texte
	case "$1" in
	ssh-keygen) texte="$(ssh -V 2>&1 </dev/null)" ;; # n'annonce pas la sienne ; même paquet que ssh
	*) texte="$("$1" --version 2>/dev/null </dev/null)" ;;
	esac || return 1
	[[ "${texte%%$'\n'*}" =~ [0-9]+(\.[0-9]+)* ]] || return 1
	printf '%s\n' "${BASH_REMATCH[0]}"
}

# dependances_manquantes FICHIER : compare le serveur à la liste d'une version (deploy/dependances).
# Écrit une ligne par écart et échoue s'il y en a. Le système n'est pas jugé ici : voir systeme_essaye.
dependances_manquantes() {
	local outil minimum paquet version ecarts=0
	while read -r outil minimum paquet; do
		case "$outil" in '' | '#'* | systeme) continue ;; esac
		if ! command -v "$outil" >/dev/null; then
			printf '%s est absent (paquet %s)\n' "$outil" "$paquet"
			ecarts=1
		elif [ "$minimum" != - ]; then
			version="$(version_outil "$outil")" || version=inconnue
			if [ "$version" = inconnue ] ||
				[ "$(printf '%s\n%s\n' "$version" "$minimum" | LC_ALL=C sort -V | head -n 1)" != "$minimum" ]; then
				printf '%s : version %s, il faut au moins %s (paquet %s)\n' "$outil" "$version" "$minimum" "$paquet"
				ecarts=1
			fi
		fi
	done <"$1"
	return "$ecarts"
}

# systeme_essaye FICHIER OS_RELEASE : vrai si ce serveur est un système de la ligne « systeme » de la
# liste, sur un processeur x86-64. Écrit son nom dans tous les cas.
systeme_essaye() {
	local id numero essayes
	id="$(sed -n 's/^ID=//p' "$2" | tr -d '"')"
	numero="$(sed -n 's/^VERSION_ID=//p' "$2" | tr -d '"')"
	printf '%s %s, %s\n' "${id:-système inconnu}" "$numero" "$(uname -m)"
	essayes=" $(sed -n "s/^systeme $id //p" "$1") "
	[ -n "$id" ] && [ -n "$numero" ] && [ "$(uname -m)" = x86_64 ] && [[ "$essayes" == *" $numero "* ]]
}

# installer_unites SRC DEST : installe dans DEST les unités systemd de SRC qui n'y sont pas déjà.
#
# Une unité en place n'est JAMAIS réécrite : elle porte la configuration du site (nom DNS,
# certificat). L'écraser remettrait les valeurs d'exemple et rendrait le portail inaccessible.
# UNITES_CHANGEES reçoit les noms des unités livrées différentes de celles en place, à comparer à la
# main ; UNITES_AJOUTEES reçoit celles qui viennent d'être installées, à retirer en cas de retour.
installer_unites() {
	local src="$1" dest="$2" u base
	UNITES_CHANGEES=""
	UNITES_AJOUTEES=""
	for u in "$src"/bastion-*.service "$src"/bastion-*.timer "$src"/bastion-*.path; do
		[ -e "$u" ] || continue
		base="${u##*/}"
		if [ ! -e "$dest/$base" ]; then
			install -D -m 0644 "$u" "$dest/$base" || return 1
			UNITES_AJOUTEES="${UNITES_AJOUTEES:+$UNITES_AJOUTEES }$base"
		elif ! cmp -s "$u" "$dest/$base"; then
			UNITES_CHANGEES="${UNITES_CHANGEES:+$UNITES_CHANGEES }$base"
		fi
	done
}
