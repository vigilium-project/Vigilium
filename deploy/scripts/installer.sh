#!/usr/bin/env bash
# Installe Vigilium sur un serveur Ubuntu neuf, en posant quelques questions.
#
#   bash /root/vigilium/derniere/deploy/scripts/installer.sh
#
# À lancer en root, depuis une version dont la signature vient d'être contrôlée : INSTALLATION.md, étape 1.
# Entrée accepte la valeur entre crochets. Après un échec, relancer la même commande : ce qui est fait
# est gardé. La clé du coffre et le certificat ne sont jamais remplacés. Aucune règle de pare-feu n'est posée.
#
# Codes de sortie : 0 réussite ; 1 échec ou refus ; 2 mauvais usage.
set -euo pipefail
umask 022

PREFIX=/opt/bastion
SECRETS=/etc/bastion
DATA=/var/lib/bastion
REPONSES="$SECRETS/installation.conf"
EN_COURS="$SECRETS/.installation-en-cours" # présent tant que l'installation n'est pas allée au bout
ZONES=/usr/share/zoneinfo
SANS_CLAVIER=0 # passe à 1 quand personne ne répond aux questions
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
	titre "2/6 Paquets et heure du serveur"
	if [ -n "$DNS" ] && ! bash "$ICI/regler-dns.sh" "$DNS" ${DOMAINE:+"$DOMAINE"}; then
		echo "Le serveur DNS du réseau n'a pas été changé. À refaire plus tard : $PREFIX/regler-dns.sh $DNS $DOMAINE"
	fi
	for p in chronyd:chrony openssl:openssl curl:curl ssh-keygen:openssh-client; do
		command -v "${p%:*}" >/dev/null || absents+=("${p#*:}")
	done
	[ -f "$ZONES/iso3166.tab" ] || absents+=(tzdata)
	if [ "${#absents[@]}" -gt 0 ]; then
		echo "Installation de : ${absents[*]}"
		export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
		# Un dépôt en échec (cédérom retiré, par exemple) ne gêne pas si les autres répondent.
		apt-get -q -o DPkg::Lock::Timeout=300 update </dev/null || echo "Un dépôt au moins ne répond pas, on essaie quand même."
		apt-get -q -y -o DPkg::Lock::Timeout=300 install "${absents[@]}" </dev/null ||
			arreter "paquets impossibles à installer : ${absents[*]}. Lire les lignes « E: » ci-dessus"
	fi
	mettre_a_l_heure
	echo
	bash "$ICI/verifier-bastion.sh" --prerequis || continuer "Des points sont à corriger ci-dessus." ||
		arreter "corriger les lignes « À CORRIGER »"
}

# mettre_a_l_heure : le fuseau du pays, puis la première source qui répond : serveur interne, serveurs publics
# authentifiés (NTS), serveurs du pays sans authentification. Chaque échec donne sa cause.
mettre_a_l_heure() {
	if [ -n "$FUSEAU" ]; then
		if timedatectl set-timezone "$FUSEAU"; then echo "Fuseau horaire : $FUSEAU."; else echo "Fuseau horaire $FUSEAU refusé : inchangé."; fi
	fi
	if [ -n "$NTP" ]; then
		if bash "$ICI/regler-heure.sh" "$NTP"; then return; fi
		echo "Le serveur de temps interne ne donne pas l'heure : essai des serveurs publics."
	fi
	if bash "$ICI/regler-heure.sh" --public; then return; fi
	if [ -n "$PAYS" ]; then
		echo "Repli sur les serveurs publics du pays, en NTP simple, sans authentification."
		if bash "$ICI/regler-heure.sh" --pays "$PAYS"; then return; fi
	fi
	echo
	echo "AUCUN serveur de temps ne répond : la cause est dans les lignes « ERREUR » ci-dessus. Sans heure juste,"
	echo "les codes TOTP sont refusés et personne ne peut se connecter. Après correction :"
	echo "  $PREFIX/regler-heure.sh --public     ou     $PREFIX/regler-heure.sh SERVEUR_INTERNE"
}

# reponses_valables : NOM est obligatoire, le reste peut être vide.
reponses_valables() {
	nom_valable "$NOM" || arreter "NOM n'est ni un nom complet ni une adresse IPv4 dans $REPONSES"
	[ -z "$DNS" ] || ipv4 "$DNS" || arreter "DNS n'est pas une adresse IPv4 dans $REPONSES"
	[ -z "$DOMAINE" ] || domaine_valable "$DOMAINE" || arreter "DOMAINE n'est pas un nom de domaine dans $REPONSES"
	[ -z "$NTP" ] || nom_ou_adresse "$NTP" || arreter "NTP n'est ni un nom ni une adresse dans $REPONSES"
	[ -z "$PAYS" ] || [[ "$PAYS" =~ ^[A-Z]{2}$ ]] || arreter "PAYS n'est pas un code à deux lettres dans $REPONSES"
	[ -z "$FUSEAU" ] || [[ "$FUSEAU" =~ ^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z][A-Za-z0-9_+-]*)*$ ]] || arreter "FUSEAU est invalide dans $REPONSES"
}
nom_ou_adresse() { [[ "$1" != -* ]] && { ipv4 "$1" || domaine_valable "${1,,}"; }; }

# relire_reponses : lues comme du texte, jamais exécutées, et contrôlées de nouveau.
relire_reponses() {
	local v
	for v in NOM DNS DOMAINE NTP PAYS FUSEAU; do
		printf -v "$v" '%s' "$(sed -n "s/^$v=//p" "$REPONSES" | tail -n 1 | tr -d "[:space:]\"'")"
	done
	reponses_valables
}

question_nom() {
	echo "Nom que les utilisateurs taperont dans leur navigateur, par exemple bastion.exemple.lan. S'il n'existe pas"
	echo "encore dans le DNS, la fin de l'installation dira quoi créer. Une adresse IP est acceptée, mais les consoles"
	echo "web et les clés FIDO2 seront alors indisponibles."
	while :; do
		demander "Nom du bastion" "$(nom_propose "$(domaine_du_serveur /etc/resolv.conf)")"
		# Personne au clavier : l'adresse, qui marche sans rien créer dans le DNS.
		[ "$SANS_CLAVIER" = 0 ] || REPONSE="$(adresse_serveur)"
		NOM="${REPONSE,,}"
		! nom_valable "$NOM" || break
		echo "  Écrire un nom complet, avec au moins un point, ou une adresse IPv4."
		[ "$SANS_CLAVIER" = 0 ] || arreter "nom de bastion refusé : $NOM"
	done
	! ipv4 "$NOM" || echo "  ATTENTION : avec une adresse IP, pas de consoles web. Un nom se donne plus tard avec changer-nom.sh."
}

question_dns() {
	echo
	echo "Serveur DNS interne, par exemple 192.168.1.10 : c'est lui qui connaît le nom des équipements. Facultatif."
	DNS="" DOMAINE=""
	while :; do
		demander "Adresse du serveur DNS interne (Entrée : garder celui du réseau)" ""
		[ -n "$REPONSE" ] || return 0
		! ipv4 "$REPONSE" || break
		echo "  Écrire une adresse IPv4, comme 192.168.1.10, ou rien."
	done
	DNS="$REPONSE"
	DOMAINE="$(domaine_du_serveur /etc/resolv.conf)"
	ipv4 "$NOM" || DOMAINE="${NOM#*.}"
	while :; do
		demander "Domaine interne que ce serveur connaît" "$DOMAINE"
		DOMAINE="${REPONSE,,}"
		if [ -z "$DOMAINE" ] || domaine_valable "$DOMAINE"; then return 0; fi
		echo "  Écrire un domaine, comme exemple.lan."
		DOMAINE=""
	done
}

question_heure() {
	local actuel choix i defaut
	echo
	echo "Serveur de temps interne, par exemple 192.168.1.10 : souvent le contrôleur de domaine. Facultatif."
	while :; do
		demander "Nom ou adresse du serveur de temps interne (Entrée : serveurs publics)" ""
		NTP="$REPONSE"
		if [ -z "$NTP" ] || nom_ou_adresse "$NTP"; then break; fi
		echo "  Écrire un nom, une adresse IPv4, ou rien."
	done

	# Le fuseau ne sert qu'à l'affichage et aux plages horaires : les codes TOTP suivent l'heure universelle.
	PAYS="" FUSEAU=""
	[ -f "$ZONES/iso3166.tab" ] || return 0
	actuel="$(timedatectl show -p Timezone --value 2>/dev/null)" || actuel=""
	defaut="$(awk -F '\t' -v f="$actuel" '!/^#/ && $3 == f { print substr($1, 1, 2); exit }' "$ZONES/zone.tab" 2>/dev/null)" || defaut=""
	echo
	echo "Pays où se trouve ce serveur, par son code (FR) ou son nom (France) : il donne le fuseau horaire."
	while :; do
		demander "Pays" "${defaut:-FR}"
		[ "$SANS_CLAVIER" = 0 ] || return 0 # personne au clavier : fuseau inchangé
		! PAYS="$(pays_connu "$REPONSE" "$ZONES")" || break
		echo "  Pays inconnu. Écrire son code à deux lettres : FR, BE, CH, CA..."
	done
	mapfile -t choix < <(fuseaux "$PAYS" "$ZONES")
	case "${#choix[@]}" in
	0) return 0 ;;
	1) FUSEAU="${choix[0]}" ;;
	*)
		echo "Ce pays a plusieurs fuseaux :"
		defaut=1
		for i in "${!choix[@]}"; do
			printf '  %2d  %s\n' "$((i + 1))" "${choix[i]}"
			[ "${choix[i]}" != "$actuel" ] || defaut=$((i + 1))
		done
		while :; do
			demander "Numéro du fuseau" "$defaut"
			if [[ "$REPONSE" =~ ^[1-9][0-9]?$ ]] && [ "$REPONSE" -le "${#choix[@]}" ]; then break; fi
			echo "  Écrire un numéro de la liste."
		done
		FUSEAU="${choix[REPONSE - 1]}"
		;;
	esac
}

questions() {
	titre "1/6 Réglages"
	if [ -e "$EN_COURS" ] && [ -s "$REPONSES" ]; then
		relire_reponses
		echo "Reprise avec les réponses déjà données : bastion $NOM, DNS ${DNS:-du réseau}, heure ${NTP:-publique}, fuseau ${FUSEAU:-inchangé}."
		demander "Les garder ? O pour oui, N pour répondre de nouveau" O
		[ "${REPONSE^^}" = N ] || return 0
	fi
	echo "Entrée garde la valeur entre crochets."
	echo
	question_nom
	question_dns
	question_heure
	reponses_valables

	install -d -m 0700 "$SECRETS" "$SECRETS/tls"
	{
		echo "# Réponses données à l'installation. Pour changer : changer-nom.sh, regler-dns.sh, regler-heure.sh ($PREFIX)."
		printf 'NOM=%s\nDNS=%s\nDOMAINE=%s\nNTP=%s\nPAYS=%s\nFUSEAU=%s\n' "$NOM" "$DNS" "$DOMAINE" "$NTP" "$PAYS" "$FUSEAU"
	} >"$REPONSES"
	touch "$EN_COURS"
}

fichiers() {
	local f scripts
	titre "3/6 Programme et comptes système"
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
	local neuf
	titre "4/6 Clé du coffre et certificat"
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
		certificat_couvre "$SECRETS/tls/cert.pem" "$NOM" ||
			echo "ATTENTION : il ne couvre pas toutes les adresses de $NOM. Le refaire ensuite : $PREFIX/changer-nom.sh"
	else
		creer_certificat "$NOM" "$SECRETS/tls" || arreter "certificat impossible à créer"
		echo "Certificat auto-signé créé pour $NOM. Le navigateur affichera un avertissement."
	fi
}

demarrer() {
	titre "5/6 Démarrage des services"
	# Surcharge, comme « systemctl edit » : une mise à jour ne la touche pas.
	install -d -m 0755 /etc/systemd/system/bastion-portal.service.d
	printf '[Service]\nEnvironment=BASTION_HOST=%s\n' "$NOM" >/etc/systemd/system/bastion-portal.service.d/installation.conf
	systemctl daemon-reload
	systemctl enable --quiet bastion-gateway bastion-portal bastion-maj.timer bastion-verifs.timer
	systemctl restart bastion-gateway bastion-portal bastion-maj.timer bastion-verifs.timer
	for _ in $(seq 30); do
		if portail_repond ""; then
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
	titre "6/6 Premier administrateur"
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

resume() {
	rm -f "$EN_COURS"
	systemctl start bastion-verifs 2>/dev/null || true
	titre "Vérification"
	"$PREFIX/verifier-bastion.sh" || true
	cat <<FIN

================================================================================
 VIGILIUM EST INSTALLÉ

 1. LE NOM DANS LE DNS
$(conseil_dns "$NOM" "$(adresse_serveur)")

 2. PARE-FEU : CE SERVEUR N'EST PAS FILTRÉ. Aucune règle n'a été posée, aucune n'a été changée.
    À l'administrateur du réseau de le protéger, ici ou sur le pare-feu de l'entreprise :
      Vers ce serveur   TCP 443 depuis les utilisateurs, TCP 22 depuis les administrateurs, rien d'autre
      Vers le réseau    TCP et UDP 53 (DNS), UDP 123 et TCP 4460 (heure)
      Vers Internet     TCP 80 et 443 (correctifs Ubuntu, versions de Vigilium)
      Équipements       TCP 5900 (VNC), 22 (SSH), 443 (consoles web), ou les ports réglés sur leurs fiches
    Un modèle facultatif, à adapter, est livré : $SOURCE/deploy/bastion.nft

 3. SE CONNECTER :  https://$NOM
    Avec le certificat créé ici, le navigateur affiche un avertissement. Avant de
    l'accepter, comparer l'empreinte SHA-256 du certificat :
    $(empreinte_certificat "$SECRETS/tls/cert.pem")

      Identifiant             $IDENTIFIANT
      Mot de passe provisoire $PROVISOIRE

    Il vaut 24 heures et ne sera plus affiché. Préparer sur un téléphone une
    application de codes (TOTP) : elle est demandée tout de suite.

 4. RÉSEAU DES ÉQUIPEMENTS : dans le portail, page « Paramètres », donner la plage où ils se
    trouvent, par exemple 192.168.1.0/24. Tant qu'elle est vide, les consoles web sont refusées.

 5. Copier la clé du coffre HORS de ce serveur, dans un gestionnaire de mots de
    passe. Sans elle, les sauvegardes sont illisibles. Pour l'afficher :
    cat $SECRETS/vault-key
================================================================================
FIN
}

principal() {
	if [ $# -gt 0 ]; then
		sed -n '2,8s/^# \{0,1\}//p' "$0" >&2
		exit 2
	fi
	ICI="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
	SOURCE="$(cd "$ICI/../.." && pwd -P)"
	# shellcheck source=deploy/scripts/lib-maj.sh
	. "$ICI/lib-maj.sh"
	trap a_la_sortie EXIT
	controler_depart
	questions
	paquets
	fichiers
	secrets
	demarrer
	administrateur
	resume
}

principal "$@"
