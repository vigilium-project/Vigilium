#!/usr/bin/env bash
# Installe Vigilium sur un serveur Ubuntu neuf, en posant quelques questions.
#
#   bash /root/vigilium/derniere/deploy/scripts/installer.sh
#   bash /root/vigilium/derniere/deploy/scripts/installer.sh --pare-feu   repose seulement le pare-feu
#
# À lancer en root, depuis une version dont la signature vient d'être contrôlée : INSTALLATION.md, étape 1.
# Entrée accepte la valeur entre crochets. Après un échec, relancer la même commande : ce qui est fait
# est gardé. La clé du coffre et le certificat ne sont jamais remplacés.
#
# Codes de sortie : 0 réussite ; 1 échec ou refus ; 2 mauvais usage.
set -euo pipefail
umask 022

PREFIX=/opt/bastion
SECRETS=/etc/bastion
DATA=/var/lib/bastion
REPONSES="$SECRETS/installation.conf"
EN_COURS="$SECRETS/.installation-en-cours" # présent tant que l'installation n'est pas allée au bout
REGLES=/etc/bastion.nft
RETOUR=vigilium-pare-feu-retour
ETAPE="préparation"

titre() {
	ETAPE="$*"
	printf '\n=== %s\n' "$*"
}
arreter() {
	printf '\nARRÊT : %s\n' "$*" >&2
	exit 1
}
a_la_sortie() {
	local code=$?
	[ "$code" = 0 ] || printf "\nInstallation interrompue à l'étape « %s ». Corriger, puis relancer la même commande.\n" "$ETAPE" >&2
}

# demander QUESTION DEFAUT : la réponse est dans REPONSE. Sans clavier, le défaut est pris.
demander() {
	# Une touche Entrée de trop, tapée après le collage, ne doit pas répondre à la place de la personne.
	[ ! -t 0 ] || while read -r -t 0.1 _; do :; done
	printf '%s%s : ' "$1" "${2:+ [$2]}"
	read -r REPONSE || printf '\n'
	REPONSE="${REPONSE//[[:space:]]/}"
	REPONSE="${REPONSE:-$2}"
}

# continuer QUESTION : vrai si la personne tape OUI.
continuer() {
	demander "$1 Taper OUI pour continuer" ""
	[ "${REPONSE^^}" = OUI ]
}

# ---------------------------------------------------------------------------------------- adresses

# nombre IPV4 : l'adresse en entier, ou échec si ce n'en est pas une.
nombre() {
	local o n=0
	[[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
	for o in "${BASH_REMATCH[@]:1}"; do
		[ "$((10#$o))" -le 255 ] || return 1
		n=$((n * 256 + 10#$o))
	done
	printf '%d\n' "$n"
}

# reseaux_valables LISTE : réseaux IPv4 séparés par des virgules, jamais plus larges que /8.
reseaux_valables() {
	local r
	[ -n "$1" ] || return 1
	for r in ${1//,/ }; do
		[[ "$r" =~ ^[0-9.]+/([0-9]{1,2})$ ]] || return 1
		[ "$((10#${BASH_REMATCH[1]}))" -ge 8 ] && [ "$((10#${BASH_REMATCH[1]}))" -le 32 ] || return 1
		nombre "${r%/*}" >/dev/null || return 1
	done
}

# nom_valable NOM : adresse IPv4, ou nom DNS complet en minuscules.
nom_valable() {
	nombre "$1" >/dev/null && return
	[ "${#1}" -le 200 ] && [[ "$1" =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]([a-z0-9-]*[a-z0-9])?$ ]]
}

# dans ADRESSE LISTE : vrai si l'adresse appartient à l'un des réseaux.
dans() {
	local r a masque
	a="$(nombre "$1")" || return 1
	for r in ${2//,/ }; do
		masque=$(((0xffffffff << (32 - 10#${r#*/})) & 0xffffffff))
		[ $((a & masque)) != $(($(nombre "${r%/*}") & masque)) ] || return 0
	done
	return 1
}

# demander_reseau QUESTION DEFAUT : repose la question tant que la réponse n'est pas un réseau.
demander_reseau() {
	for _ in 1 2 3; do
		demander "$1" "$2"
		if reseaux_valables "$REPONSE"; then return 0; fi
		echo "  Écrire un réseau comme 192.168.1.0/24, ou plusieurs séparés par des virgules."
	done
	arreter "aucun réseau valable"
}

# postes_ssh : adresses IPv4 des connexions SSH ouvertes en ce moment sur ce serveur.
postes_ssh() {
	ss -Htn state established 'sport = :22' 2>/dev/null | awk '{ print $NF }' |
		sed -E 's/^\[::ffff:([0-9.]+)\]/\1/; s/:[0-9]+$//' | grep -E '^[0-9.]+$' | sort -u
}

# ------------------------------------------------------------------------------------------ étapes

controler_depart() {
	[ "$(id -u)" = 0 ] || arreter "ce script se lance en root. Taper d'abord : sudo -i"
	[ -x "$SOURCE/bastion" ] || arreter "programme absent de $SOURCE : refaire l'étape 1 d'INSTALLATION.md"
	if [ -e "$DATA/bastion.db" ] && [ ! -e "$EN_COURS" ]; then
		arreter "Vigilium est déjà installé ici. Pour le mettre à jour : $PREFIX/mettre-a-jour.sh --derniere"
	fi
	if grep -qw boot=casper /proc/cmdline; then
		echo "ATTENTION : Ubuntu tourne depuis le support d'installation (mode « Essayer »). TOUT sera effacé au"
		echo "prochain redémarrage, clé du coffre comprise. Installer d'abord Ubuntu Server sur le disque."
		continuer "Seulement pour un essai sans lendemain." || arreter "installer d'abord Ubuntu sur le disque"
	fi
}

paquets() {
	local p absents=()
	titre "1/7 Paquets et heure du serveur"
	for p in chronyd:chrony nft:nftables openssl:openssl curl:curl ssh-keygen:openssh-client; do
		command -v "${p%:*}" >/dev/null || absents+=("${p#*:}")
	done
	if [ "${#absents[@]}" -gt 0 ]; then
		echo "Installation de : ${absents[*]}"
		export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
		# Un dépôt en échec (cédérom retiré, par exemple) ne gêne pas si les autres répondent.
		apt-get -q -o DPkg::Lock::Timeout=300 update </dev/null || echo "Un dépôt au moins ne répond pas, on essaie quand même."
		apt-get -q -y -o DPkg::Lock::Timeout=300 install "${absents[@]}" </dev/null ||
			arreter "paquets impossibles à installer : ${absents[*]}. Lire les lignes « E: » ci-dessus"
	fi
	if ! bash "$ICI/regler-heure.sh" --public; then
		echo "Les serveurs de temps publics ne répondent pas. Faire ouvrir UDP 123 et TCP 4460 vers Internet, ou"
		echo "indiquer ceux du réseau : bash $ICI/regler-heure.sh NOM_DU_SERVEUR_DE_TEMPS"
	fi
	echo
	bash "$ICI/verifier-bastion.sh" --prerequis || continuer "Des points sont à corriger ci-dessus." ||
		arreter "corriger les lignes « À CORRIGER »"
}

# relire_reponses : lues comme du texte, jamais exécutées, et contrôlées de nouveau.
relire_reponses() {
	local v
	[ -s "$REPONSES" ] || arreter "$REPONSES est absent"
	for v in NOM UTILISATEURS ADMINS CIBLES; do
		printf -v "$v" '%s' "$(sed -n "s/^$v=//p" "$REPONSES" | tail -n 1 | tr -d "[:space:]\"'")"
	done
	nom_valable "$NOM" || arreter "NOM n'est ni un nom complet ni une adresse IPv4 dans $REPONSES"
	for v in UTILISATEURS ADMINS CIBLES; do
		reseaux_valables "${!v}" || arreter "$v n'est pas un réseau valable dans $REPONSES"
	done
}

questions() {
	local interface adresse reseau p admins
	titre "2/7 Réglages"
	if [ -e "$EN_COURS" ] && [ -s "$REPONSES" ]; then
		relire_reponses
		echo "Reprise avec les réponses déjà données : bastion $NOM, portail $UTILISATEURS, SSH $ADMINS, cibles $CIBLES."
		demander "Les garder ? O pour oui, N pour répondre de nouveau" O
		[ "${REPONSE^^}" = N ] || return 0
	fi
	interface="$(ip -4 route show default | sed -nE 's/.* dev ([^ ]+).*/\1/p' | head -n 1)"
	adresse="$(ip -4 -o addr show ${interface:+dev "$interface"} scope global | awk '{ sub("/.*", "", $4); print $4; exit }')"
	reseau="$(ip -4 route show ${interface:+dev "$interface"} scope link proto kernel | awk '$1 ~ "/" { print $1; exit }')"
	reseaux_valables "$reseau" || reseau=""

	echo "Entrée garde la valeur entre crochets. En cas de doute, garder toutes les valeurs proposées."
	echo
	echo "Nom que les utilisateurs taperont dans leur navigateur, par exemple bastion.exemple.lan. Il doit exister dans"
	echo "le DNS. Sans nom, garder l'adresse du serveur : les consoles web et les clés FIDO2 seront indisponibles."
	while :; do
		demander "Nom ou adresse du bastion" "$adresse"
		NOM="${REPONSE,,}"
		! nom_valable "$NOM" || break
		echo "  Écrire un nom complet, avec au moins un point, ou une adresse IPv4."
		[ -t 0 ] || arreter "nom de bastion refusé : $NOM"
	done
	echo
	demander_reseau "Réseau des personnes qui ouvriront le portail" "$reseau"
	UTILISATEURS="$REPONSE"
	admins="$UTILISATEURS"
	for p in $(postes_ssh); do dans "$p" "$admins" || admins+=",$p/32"; done
	demander_reseau "Réseau des postes qui administrent ce serveur en SSH" "$admins"
	ADMINS="$REPONSE"
	for p in $(postes_ssh); do
		dans "$p" "$ADMINS" || echo "  ATTENTION : $p est connecté en SSH et n'est pas dans $ADMINS. Le pare-feu le bloquera."
	done
	demander_reseau "Réseau des équipements à atteindre (postes, serveurs, consoles)" "$UTILISATEURS"
	CIBLES="$REPONSE"

	install -d -m 0700 "$SECRETS" "$SECRETS/tls"
	{
		echo "# Réponses données à l'installation. Après un changement : installer.sh --pare-feu (INSTALLATION.md)."
		printf 'NOM=%s\nUTILISATEURS=%s\nADMINS=%s\nCIBLES=%s\n' "$NOM" "$UTILISATEURS" "$ADMINS" "$CIBLES"
	} >"$REPONSES"
	touch "$EN_COURS"
}

fichiers() {
	local f scripts
	titre "3/7 Programme et comptes système"
	install -D -m 0755 "$SOURCE/bastion" "$PREFIX/bastion"
	# La liste des scripts installés n'existe qu'à un endroit : celui qui les renouvelle.
	read -ra scripts < <(sed -n 's/^SCRIPTS=(\(.*\))$/\1/p' "$ICI/mettre-a-jour.sh")
	[ "${#scripts[@]}" -gt 1 ] || arreter "liste des scripts illisible dans mettre-a-jour.sh"
	for f in "${scripts[@]}"; do install -m 0755 "$ICI/$f" "$PREFIX/$f"; done
	install -m 0644 "$SOURCE/INSTALLATION.md" "$SOURCE/deploy/dependances" "$PREFIX/"
	install -D -m 0644 "$SOURCE/deploy/sysusers.d/bastion.conf" /etc/sysusers.d/bastion.conf
	systemd-sysusers
	installer_unites "$SOURCE/deploy/systemd" /etc/systemd/system
	"$PREFIX/bastion" version | sed 's/^/Version installée : /'
}

secrets() {
	local neuf noms
	titre "4/7 Clé du coffre et certificat"
	if [ -s "$SECRETS/vault-key" ]; then
		echo "Clé du coffre déjà présente : gardée."
	else
		neuf="$(umask 077 && mktemp "$SECRETS/.vault-key.XXXXXX")"
		"$PREFIX/bastion" genkey >"$neuf"
		chmod 0400 "$neuf"
		mv -T "$neuf" "$SECRETS/vault-key"
		echo "Clé du coffre créée."
	fi

	# La clé de signature contrôlée à l'étape 1, pas celle que l'archive prétend être la bonne. Le fichier
	# livré n'est pris, pour ses explications, que s'il contient exactement la même clé.
	neuf="$SOURCE/signataires-verifies"
	if [ ! -f "$neuf" ]; then
		echo "Aucune clé de signature contrôlée : les mises à jour resteront impossibles (upgrade.md)."
	elif ! signataires_valables "$neuf"; then
		arreter "$neuf n'a pas la forme prévue : refaire l'étape 1 d'INSTALLATION.md"
	else
		! cmp -s <(grep -vE '^(#|$)' "$neuf") <(grep -vE '^(#|$)' "$SOURCE/deploy/signataires-autorises") ||
			neuf="$SOURCE/deploy/signataires-autorises"
		install -m 0644 "$neuf" "$SECRETS/signataires-autorises"
		echo "Clé de signature des mises à jour enregistrée."
	fi

	if [ -s "$SECRETS/tls/cert.pem" ] && [ -s "$SECRETS/tls/key.pem" ]; then
		echo "Certificat déjà présent : gardé."
	else
		noms="DNS:$NOM,DNS:console.$NOM"
		! nombre "$NOM" >/dev/null || noms="IP:$NOM"
		(
			umask 077
			openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 -sha256 \
				-subj "/CN=Vigilium" -addext "subjectAltName=$noms" -addext "extendedKeyUsage=serverAuth" \
				-keyout "$SECRETS/tls/key.pem" -out "$SECRETS/tls/cert.pem" 2>/dev/null
		) || arreter "certificat impossible à créer"
		chmod 0400 "$SECRETS/tls/key.pem" "$SECRETS/tls/cert.pem"
		echo "Certificat auto-signé créé pour $NOM. Le navigateur affichera un avertissement."
	fi
}

demarrer() {
	local s
	titre "5/7 Démarrage des services"
	# Surcharges, comme « systemctl edit » : une mise à jour ne les touche pas.
	for s in portal gateway; do install -d -m 0755 "/etc/systemd/system/bastion-$s.service.d"; done
	printf '[Service]\nEnvironment=BASTION_HOST=%s\n' "$NOM" >/etc/systemd/system/bastion-portal.service.d/installation.conf
	printf '[Service]\nEnvironment=BASTION_RESEAUX=%s\n' "$CIBLES" >/etc/systemd/system/bastion-gateway.service.d/installation.conf
	systemctl daemon-reload
	systemctl enable --quiet bastion-gateway bastion-portal bastion-maj.timer bastion-verifs.timer
	systemctl restart bastion-gateway bastion-portal bastion-maj.timer bastion-verifs.timer
	# « curl -k » : le serveur se parle à lui-même, sans secret, pour savoir si le portail répond.
	for _ in $(seq 30); do
		if curl -fsk --noproxy '*' --max-time 5 --resolve "$NOM:443:127.0.0.1" "https://$NOM/login" -o /dev/null; then
			echo "Le portail répond."
			return
		fi
		sleep 1
	done
	journalctl -t bastion -n 15 --no-pager >&2 || true
	arreter "le portail ne répond pas. Les dernières lignes du journal sont ci-dessus"
}

administrateur() {
	local sortie
	titre "6/7 Premier administrateur"
	for _ in 1 2 3; do
		demander "Identifiant" admin
		IDENTIFIANT="${REPONSE,,}"
		# Reprise : le compte existe peut-être déjà. Un nouveau mot de passe provisoire remplace alors l'ancien.
		if sortie="$("$PREFIX/bastion" user-add "$IDENTIFIANT" Administrateur 2>/dev/null)" ||
			sortie="$("$PREFIX/bastion" user-reset "$IDENTIFIANT" 2>/dev/null)"; then
			PROVISOIRE="$(sed -n 's/^Mot de passe provisoire.* : //p' <<<"$sortie")"
			# La copie du journal d'audit, en JSON, n'apprend rien à la personne : seul le résultat est montré.
			"$PREFIX/bastion" full-admin-grant "$IDENTIFIANT" 2>&1 | sed '/^{"time"/d'
			return
		fi
		echo "  Identifiant refusé : de 2 à 32 lettres minuscules, chiffres, points ou tirets."
	done
	arreter "compte non créé : journalctl -t bastion"
}

# regles : le modèle livré, avec les réseaux de ce serveur.
regles() {
	sed -E "s#^define USERS .*#define USERS    = { ${UTILISATEURS//,/, } }#
		s#^define CIBLES .*#define CIBLES   = { ${CIBLES//,/, } }#
		/set admin_ssh/,/}/ s#elements = .*#elements = { ${ADMINS//,/, } }#
		s/^([[:space:]]*)# (meta skuid \"?bastion-maj\"? tcp dport 443 accept)/\1\2/" "$SOURCE/deploy/bastion.nft"
}

parefeu() {
	titre "7/7 Pare-feu"
	echo "Entrées permises : portail (443) depuis $UTILISATEURS, SSH (22) depuis $ADMINS. Le reste est bloqué."
	regles >"$REGLES"
	nft -c -f "$REGLES" || arreter "règles refusées par nftables : $REGLES"
	{
		echo 'flush ruleset'
		cat "$REGLES"
	} >"$REGLES.complet"
	{
		echo 'flush ruleset'
		nft list ruleset
	} >/etc/bastion-precedent.nft

	# Retour automatique, tenu par systemd : il a lieu même si cette connexion est coupée.
	systemctl stop "$RETOUR.timer" 2>/dev/null || true
	systemd-run --quiet --collect --unit="$RETOUR" --on-active=300 --timer-property=AccuracySec=1s \
		/bin/sh -c 'nft -f /etc/bastion-precedent.nft || { nft flush ruleset; ufw reload; }'
	nft -f "$REGLES.complet"
	echo
	echo "Pare-feu en place POUR 5 MINUTES. Sans confirmation, l'ancien réglage revient tout seul."
	echo "  - En SSH : ouvrir une DEUXIÈME connexion à ce serveur. Si elle marche, revenir ici et taper OUI."
	echo "  - Au clavier et à l'écran du serveur : taper OUI."
	if ! continuer "Le serveur est toujours joignable ?"; then
		systemctl stop "$RETOUR.timer" 2>/dev/null || true
		nft -f /etc/bastion-precedent.nft || nft flush ruleset
		rm -f "$REGLES.complet"
		echo "Pare-feu retiré : ce serveur n'est PAS filtré. Le poser plus tard : bash $ICI/installer.sh --pare-feu"
		return
	fi
	systemctl stop "$RETOUR.timer" 2>/dev/null || true
	nft -f "$REGLES.complet" # confirmé après le délai : le retour a déjà retiré les règles
	[ ! -e /etc/nftables.conf ] || [ -e /etc/nftables.conf.origine ] || cp /etc/nftables.conf /etc/nftables.conf.origine
	mv -T "$REGLES.complet" /etc/nftables.conf
	if command -v ufw >/dev/null && grep -q '^ENABLED=yes' /etc/ufw/ufw.conf 2>/dev/null; then
		ufw disable >/dev/null 2>&1 || true
		nft -f /etc/nftables.conf
		echo "ufw est désactivé : ces règles le remplacent."
	fi
	systemctl enable --quiet nftables
	echo "Pare-feu actif, y compris après un redémarrage."
}

resume() {
	local empreinte
	empreinte="$(openssl x509 -in "$SECRETS/tls/cert.pem" -noout -fingerprint -sha256 | sed 's/.*=//')"
	rm -f "$EN_COURS"
	systemctl start bastion-verifs 2>/dev/null || true
	titre "Vérification"
	"$PREFIX/verifier-bastion.sh" || true
	cat <<FIN

================================================================================
 VIGILIUM EST INSTALLÉ

 1. Ouvrir dans un navigateur :  https://$NOM
    Avec le certificat créé ici, le navigateur affiche un avertissement. Avant de
    l'accepter, comparer l'empreinte SHA-256 du certificat :
    $empreinte

 2. Se connecter :
      Identifiant             $IDENTIFIANT
      Mot de passe provisoire $PROVISOIRE
    Il vaut 24 heures et ne sera plus affiché. Préparer sur un téléphone une
    application de codes (TOTP) : elle est demandée tout de suite.

 3. Copier la clé du coffre HORS de ce serveur, dans un gestionnaire de mots de
    passe. Sans elle, les sauvegardes sont illisibles. Pour l'afficher :
    cat $SECRETS/vault-key
================================================================================
FIN
}

principal() {
	if [ $# -gt 1 ] || { [ $# = 1 ] && [ "$1" != --pare-feu ]; }; then
		sed -n '2,9s/^# \{0,1\}//p' "$0" >&2
		exit 2
	fi
	ICI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
	SOURCE="$(cd "$ICI/../.." && pwd -P)"
	# shellcheck source=deploy/scripts/lib-maj.sh
	. "$ICI/lib-maj.sh"
	trap a_la_sortie EXIT
	if [ $# = 1 ]; then
		[ "$(id -u)" = 0 ] || arreter "ce script se lance en root. Taper d'abord : sudo -i"
		relire_reponses
		parefeu
		return
	fi
	controler_depart
	paquets
	questions
	fichiers
	secrets
	demarrer
	administrateur
	parefeu
	resume
}

principal "$@"
