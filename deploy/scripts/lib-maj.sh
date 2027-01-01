# shellcheck shell=bash
# Fonctions communes aux scripts de Vigilium (installation, nom, mise à jour, vérifications), vérifiées par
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

# ---------------------------------------------------------------------------------------- questions

# demander QUESTION DEFAUT : la réponse est dans REPONSE. Entrée fermée : le défaut est pris, et SANS_CLAVIER vaut 1.
demander() {
	# Une touche Entrée de trop, tapée après le collage, ne doit pas répondre à la place de la personne.
	[ ! -t 0 ] || while read -r -t 0.1 _; do :; done
	printf '%s%s : ' "$1" "${2:+ [$2]}"
	read -r REPONSE || {
		# shellcheck disable=SC2034 # lue par installer.sh
		SANS_CLAVIER=1
		printf '\n'
	}
	REPONSE="${REPONSE//[[:space:]]/}"
	REPONSE="${REPONSE:-$2}"
}

# continuer QUESTION [MOT] : vrai si la personne tape le mot demandé, OUI par défaut.
continuer() {
	demander "$1 Taper ${2:-OUI} pour continuer" ""
	[ "${REPONSE^^}" = "${2:-OUI}" ]
}

# --------------------------------------------------------------------- adresse, nom et certificat

# ipv4 ADRESSE : vrai si c'est une adresse IPv4, sans zéro en tête (certains programmes le liraient en octal).
ipv4() { [[ "$1" =~ ^((25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(\.|$)){4}$ ]] && ! [[ "$1" =~ (^|\.)0[0-9]|\.$ ]]; }

# nom_dns NOM : nom DNS complet en minuscules. nom_valable NOM : la même chose, ou une adresse IPv4.
nom_dns() { [ "${#1}" -le 200 ] && [[ "$1" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; }
nom_valable() { ipv4 "$1" || nom_dns "$1"; }

# domaine_valable DOMAINE : comme un nom DNS, mais un seul mot suffit (« lan »).
domaine_valable() { nom_dns "x.$1"; }

# domaine_du_serveur RESOLV_CONF : premier domaine de recherche, ou rien.
domaine_du_serveur() {
	local d
	d="$(awk '/^search/ { d = tolower($2) } END { print d }' "$1" 2>/dev/null)" || return 0
	! domaine_valable "$d" || printf '%s\n' "$d"
}

# nom_propose DOMAINE : « bastion. » suivi du domaine du serveur. Sans domaine, « .test », que la norme
# (RFC 6761) réserve aux essais : ce nom n'existera jamais sur Internet.
nom_propose() { printf 'bastion.%s\n' "${1:-vigilium.test}"; }

# adresse_serveur : adresse IPv4 par laquelle ce serveur sort, ou la première qu'il porte.
adresse_serveur() {
	local a
	a="$(ip -4 route get 192.0.2.1 2>/dev/null | sed -nE 's/.* src ([0-9.]+).*/\1/p')" || a=""
	[ -n "$a" ] || a="$(ip -4 -o addr show scope global | awk '{ sub("/.*", "", $4); print $4; exit }')"
	printf '%s\n' "$a"
}

# certificat_couvre FICHIER NOM : vrai si le certificat vaut pour ce nom, pour celui des consoles web et pour
# l'adresse de chaque équipement (c1.console.NOM, c2.console.NOM...).
certificat_couvre() {
	local n
	[ -s "$1" ] || return 1
	if ipv4 "$2"; then
		openssl x509 -in "$1" -noout -checkip "$2" 2>/dev/null | grep -q 'does match'
		return
	fi
	for n in "$2" "console.$2" "c1.console.$2"; do
		openssl x509 -in "$1" -noout -checkhost "$n" 2>/dev/null | grep -q 'does match' || return 1
	done
}

# certificat_autosigne FICHIER : vrai pour un certificat seul, signé par sa propre clé.
certificat_autosigne() {
	[ "$(grep -c 'BEGIN CERTIFICATE' "$1")" = 1 ] &&
		[ "$(openssl x509 -in "$1" -noout -subject_hash)" = "$(openssl x509 -in "$1" -noout -issuer_hash)" ] &&
		openssl verify -no_check_time -CAfile "$1" "$1" >/dev/null 2>&1
}

# creer_certificat NOM DOSSIER : certificat auto-signé et sa clé, réservés à root, dans cert.pem et key.pem.
creer_certificat() {
	local noms="DNS:$1,DNS:console.$1,DNS:*.console.$1"
	! ipv4 "$1" || noms="IP:$1"
	(
		umask 077
		openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 825 -sha256 \
			-subj "/CN=Vigilium" -addext "subjectAltName=$noms" -addext "extendedKeyUsage=serverAuth" \
			-keyout "$2/key.pem" -out "$2/cert.pem" 2>/dev/null
	) || return 1
	chmod 0400 "$2/key.pem" "$2/cert.pem"
}

empreinte_certificat() { openssl x509 -in "$1" -noout -fingerprint -sha256 | sed 's/.*=//'; }

# mene_ici NOM ADRESSE : vrai si le DNS, vu de ce serveur, donne cette adresse pour ce nom.
mene_ici() { timeout 10 getent ahostsv4 "$1" 2>/dev/null | grep -q "^${2//./\\.} "; }

# conseil_dns NOM ADRESSE : les enregistrements DNS à créer et, pour un essai, la ligne du fichier hosts.
conseil_dns() {
	local n manque=0
	if ipv4 "$1"; then
		cat <<FIN
 Installé avec une adresse IP : les consoles web et les clés FIDO2 sont indisponibles.
 Pour donner un nom au bastion :  /opt/bastion/changer-nom.sh
FIN
		return
	fi
	for n in "$1" "console.$1" "c1.console.$1"; do mene_ici "$n" "$2" || manque=1; done
	if [ "$manque" = 0 ]; then
		echo " Le DNS mène bien à ce serveur, consoles web comprises."
		return
	fi
	cat <<FIN
 Enregistrements à créer dans le DNS, tous les trois de type A, vers $2 :
    $1
    console.$1
    *.console.$1        (une adresse par équipement : c1, c2, c3...)

 En attendant, pour un essai depuis un PC Windows : ouvrir « cmd » en administrateur, y coller cette ligne.
 Le fichier hosts ne connaît pas « * » : elle ne couvre que les cinq premiers équipements.

(echo.& echo $2 $1 console.$1 c1.console.$1 c2.console.$1 c3.console.$1 c4.console.$1 c5.console.$1)>>%SystemRoot%\\System32\\drivers\\etc\\hosts & ipconfig /flushdns

FIN
}

# ------------------------------------------------------------------------------------------ portail

# reglage NOM DEFAUT : valeur d'une variable du portail selon systemd, « systemctl edit » compris.
reglage() {
	local v
	v="$(systemctl show -p Environment --value bastion-portal | tr ' ' '\n' | sed -n "s/^$1=//p" | tail -n 1)"
	printf '%s\n' "${v:-$2}"
}

# portail_repond [CERTIFICAT] : le portail répond en TLS sous son vrai nom, à son adresse d'écoute. Avec CERTIFICAT,
# c'est bien celui-là qu'il présente, et il vaut pour ce nom. Sinon « curl -k » : le serveur se parle à lui-même,
# aucun secret n'est envoyé, et le certificat, souvent interne, n'est pas jugé ici.
portail_repond() {
	local hote ecoute port adresse tls=(-k)
	[ -z "${1:-}" ] || tls=(--cacert "$1")
	hote="$(reglage BASTION_HOST localhost)"
	ecoute="$(reglage BASTION_LISTEN :443)"
	port="${ecoute##*:}"
	adresse="${ecoute%:*}"
	case "$adresse" in '' | 0.0.0.0 | '[::]') adresse=127.0.0.1 ;; esac
	curl -fs "${tls[@]}" --noproxy '*' --max-time 5 --resolve "$hote:$port:$adresse" "https://$hote:$port/login" -o /dev/null
}

# ------------------------------------------------------------------------------- DNS, pays et fuseau

# dns_repond ADRESSE [PORT] : vrai si un serveur DNS répond là. La question (les serveurs de la racine) n'attend
# pas de réponse utile : même un refus prouve que le serveur est joint et parle DNS.
dns_repond() {
	local recu
	for _ in 1 2 3; do
		recu="$(
			exec 3<>"/dev/udp/$1/${2:-53}" || exit 1
			printf '\x56\x47\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01' >&3
			timeout 2 head -c 12 <&3 2>/dev/null | od -An -tx1 | tr -d ' \n'
		)" 2>/dev/null || recu=""
		# Même numéro de question, et le bit « réponse ».
		[[ "$recu" =~ ^5647[89a-f] ]] && return 0
	done
	return 1
}

# pays_connu PAYS DOSSIER : code à deux lettres d'un pays donné par son code ou par son nom, anglais comme dans
# /usr/share/zoneinfo/iso3166.tab, ou français pour les plus courants. Échoue s'il est inconnu.
pays_connu() {
	local p
	p="$(tr -d " '-" <<<"$1" | sed 's/[éèêë]/e/g; s/[ÉÈÊË]/E/g; s/[ôÔ]/O/g; s/[çÇ]/C/g' | tr '[:lower:]' '[:upper:]')"
	case "$p" in
	BELGIQUE) p=BE ;; SUISSE) p=CH ;; ALLEMAGNE) p=DE ;; ESPAGNE) p=ES ;; ITALIE) p=IT ;; PAYSBAS) p=NL ;;
	ROYAUMEUNI | ANGLETERRE | UK) p=GB ;; ETATSUNIS) p=US ;; MAROC) p=MA ;; ALGERIE) p=DZ ;; TUNISIE) p=TN ;;
	LAREUNION | REUNION) p=RE ;; GUYANE) p=GF ;; NOUVELLECALEDONIE) p=NC ;; POLYNESIE) p=PF ;; COTEDIVOIRE) p=CI ;;
	esac
	awk -F '\t' -v p="$p" '/^#/ { next } { n = toupper($2); gsub(/[ \x27-]/, "", n) }
		$1 == p || n == p { print $1; vu = 1; exit } END { exit !vu }' "$2/iso3166.tab"
}

# fuseaux PAYS DOSSIER : fuseaux horaires d'un pays, un par ligne. zone.tab donne une ville du pays même ;
# zone1970.tab, plus courte, peut donner celle d'un voisin qui a la même heure.
fuseaux() {
	local t
	for t in zone.tab zone1970.tab; do
		[ -f "$2/$t" ] || continue
		awk -F '\t' -v p="$1" '!/^#/ && index("," $1 ",", "," p ",") { print $3 }' "$2/$t"
		return
	done
	return 1
}
