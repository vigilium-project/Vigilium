#!/usr/bin/env bash
# Essais de la mise à jour : bash deploy/scripts/test-maj.sh (sans root, ne touche pas au système).
#
# Vrai script, vrai binaire, vraies signatures et vraies bases, dans une racine jetable. Seuls
# systemctl et curl sont simulés : la simulation écrit dans la base au démarrage, comme le ferait
# une nouvelle version, et peut être mise en panne pour une version donnée.
set -euo pipefail

ici="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=deploy/scripts/lib-maj.sh
. "$ici/lib-maj.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
trap 'echo "ÉCHEC  commande inattendue, ligne $LINENO" >&2' ERR

n=0
ok() {
	n=$((n + 1))
	printf 'ok     %s\n' "$1"
}
echec() {
	printf 'ÉCHEC  %s\n' "$1" >&2
	[ ! -f "$tmp/sortie" ] || sed 's/^/       | /' "$tmp/sortie" >&2
	exit 1
}
verifie() {
	local quoi="$1"
	shift
	"$@" || echec "$quoi"
	ok "$quoi"
}
refuse() {
	local quoi="$1"
	shift
	! "$@" || echec "$quoi"
	ok "$quoi"
}

# ------------------------------------------------------------------------------ fonctions seules

verifie "v1.10.0 suit v1.9.0" plus_recente v1.10.0 v1.9.0
verifie "la version finale suit sa version d'essai" plus_recente v1.0.0 v1.0.0-rc.2
verifie "rc.10 suit rc.2" plus_recente v1.0.0-rc.10 v1.0.0-rc.2
refuse "une version d'essai ne suit pas la finale" plus_recente v1.0.0-rc.1 v1.0.0
refuse "une version ne suit pas elle-même" plus_recente v1.0.0 v1.0.0
verifie "nom d'archive reconnu" [ "$(version_archive vigilium-v1.2.3-rc.1-linux-amd64.tar.gz)" = v1.2.3-rc.1 ]
for nom in vigilium-1.2.3-linux-amd64.tar.gz vigilium-v1.2-linux-amd64.tar.gz vigilium-v01.2.3-linux-amd64.tar.gz \
	'vigilium-v1.2.3/../x-linux-amd64.tar.gz' 'vigilium-v1.2.3-linux-amd64.tar.gz.exe'; do
	refuse "nom refusé : $nom" version_archive "$nom"
done

# Système et dépendances.
D="$ici/../dependances"
printf 'ID=ubuntu\nVERSION_ID="24.04"\n' >"$tmp/os"
verifie "système essayé" [ "$(systeme_essaye "$D" "$tmp/os")" = "ubuntu 24.04, x86_64" ]
printf 'ID=ubuntu\nVERSION_ID="24.10"\n' >"$tmp/os"
essaye() { systeme_essaye "$D" "$tmp/os" >/dev/null; }
refuse "autre version d'Ubuntu refusée" essaye
printf 'ID=debian\nVERSION_ID="24.04"\n' >"$tmp/os"
refuse "autre distribution refusée" essaye
: >"$tmp/os"
refuse "système inconnu refusé" essaye
manque() { # LIGNE ATTENDU
	printf '%s\n' "$1" >"$tmp/liste"
	! dependances_manquantes "$tmp/liste" >"$tmp/sortie" && grep -qF "$2" "$tmp/sortie"
}
verifie "dépendances de cette version présentes ici" dependances_manquantes "$D"
verifie "dépendance absente nommée, avec son paquet" manque "outil-absent - paquet-x" "outil-absent est absent (paquet paquet-x)"
verifie "version trop ancienne nommée" manque "bash 99.1 bash" "il faut au moins 99.1 (paquet bash)"
verifie "version illisible : refus" manque "true 1 coreutils-x" "true"
verifie "texte prêt pour du JSON" [ "$(json $'a"b\\c\nd')" = 'a\"b\\c d' ]
rm -f "$tmp/sortie"

# ------------------------------------------------------------------------------ racine jetable

R="$tmp/racine"
A="$tmp/archives"
mkdir -p "$R/opt/bastion" "$R/var/lib/bastion" "$R/etc/bastion" "$R/etc/systemd/system" "$tmp/bin" "$A"
chmod 0755 "$R/etc/bastion"
printf 'ID=ubuntu\nVERSION_ID="24.04"\n' >"$R/etc/os-release"
echo yes >"$tmp/heure"

cat >"$tmp/bin/systemctl" <<'S'
#!/usr/bin/env bash
R="$BASTION_RACINE_ESSAI"
echo "$*" >>"$R/../systemctl.log"
case "$1" in
--version) echo "systemd $(cat "$R/../systemd" 2>/dev/null || echo 255) (essai)" ;;
is-enabled) case "$3" in bastion-version-*) [ -e "$R/../recherche" ] ;; nftables) [ ! -e "$R/../sans-nft" ] ;; esac ;;
is-failed) if [ "$3" = nftables ]; then [ -e "$R/../nft-rate" ]; else [ -e "$R/../recherche-ratee" ]; fi ;;
start)
	touch "$R/../actif-$2"
	if [ "$2" = bastion-version-telecharger ]; then
		CREDENTIALS_DIRECTORY="$R/../credentials" "$R/opt/bastion/telecharger-version.sh" || exit 1
	fi
	if [ "$2" = systemd-timesyncd ] && [ -e "$R/../temps-repond" ]; then touch "$R/run/systemd/timesync/synchronized"; fi
	if [ "$2" = bastion-gateway ]; then
		BASTION_DATA="$R/var/lib/bastion" "$R/opt/bastion/bastion" user-add "u$(date +%N)" X >/dev/null 2>&1
		# Une version en panne laisse derrière elle un journal WAL étranger à l'ancienne base.
		if [ "$("$R/opt/bastion/bastion" version)" = "$(cat "$R/../panne" 2>/dev/null)" ]; then
			echo parasite >"$R/var/lib/bastion/bastion.db-wal"
		fi
	fi
	;;
stop) rm -f "$R/../actif-$2" "$R/../actif-$3" ;;
is-active) case "$3" in *.timer) ;; *) [ -e "$R/../actif-$3" ] ;; esac ;;
show)
	hote="$(sed -n 's/^Environment=BASTION_HOST=//p' "$R/etc/systemd/system/bastion-portal.service.d/installation.conf" 2>/dev/null)"
	hote="$(cat "$R/../hote-impose" 2>/dev/null || echo "${hote:-bastion.exemple.lan}")"
	echo "BASTION_LISTEN=$(cat "$R/../ecoute" 2>/dev/null || echo :443) BASTION_HOST=$hote"
	;;
restart) [ "$2" != "$(cat "$R/../refuse-redemarrage" 2>/dev/null)" ] ;;
esac
S
# Le DNS vu du serveur : les noms listés dans dns-connus, avec l'adresse que rend « ip route get ».
cat >"$tmp/bin/getent" <<'S'
#!/bin/sh
grep -qxF "$2" "$BASTION_RACINE_ESSAI/../dns-connus" 2>/dev/null || exit 2
echo "192.0.2.5      STREAM $2"
S
cat >"$tmp/bin/resolvectl" <<'S'
#!/bin/sh
for n; do :; done
grep -qxF "$n" "$BASTION_RACINE_ESSAI/../dns-connus" 2>/dev/null
S
printf '#!/bin/sh\necho "192.0.2.1 via 192.0.2.254 dev eth0 src 192.0.2.5 uid 0"\n' >"$tmp/bin/ip"
cat >"$tmp/bin/curl" <<'S'
#!/usr/bin/env bash
R="$BASTION_RACINE_ESSAI"
[ "$1" != --version ] || {
	echo "curl 8.5.0 (essai)"
	exit
}
P=https://github.com/vigilium-project/Vigilium/releases
sortie="" url=""
for a in "$@"; do
	[ "${avant:-}" != -o ] || sortie="$a"
	case "$a" in https://github.com/*) url="$a" ;; esac
	avant="$a"
done
case "$url" in
"$P/latest") # adresse vers laquelle GitHub redirige, ou panne si le fichier est absent
	cat "$R/../derniere"
	exit
	;;
"$P/download/"*)
	echo "$url" >>"$R/../telechargements"
	cp "$R/../archives/$(cat "$R/../source" 2>/dev/null || echo .)/${url#"$P/download/"}" "$sortie"
	exit
	;;
esac
attendu="$(cat "$R/../joignable" 2>/dev/null || echo 443:127.0.0.1)"
case "$*" in *"$(cat "$R/../nom-servi" 2>/dev/null || echo bastion.exemple.lan):$attendu "*) ;; *) exit 1 ;; esac
[ "$("$R/opt/bastion/bastion" version)" != "$(cat "$R/../panne" 2>/dev/null)" ]
S
cat >"$tmp/bin/timedatectl" <<'S'
#!/bin/sh
case "$*" in
*NTPSynchronized*) cat "$BASTION_RACINE_ESSAI/../heure" ;;
*ServerName*) echo temps.exemple.lan ;;
esac
S
printf '#!/bin/sh\necho "ERREUR : GitHub ne répond pas"\n' >"$tmp/bin/journalctl"
printf '#!/bin/sh\nexit 0\n' >"$tmp/bin/logger"
cat >"$tmp/bin/sleep" <<'S'
#!/bin/sh
[ ! -e "$BASTION_RACINE_ESSAI/../interrompre" ] || kill -TERM "$PPID"
S
chmod +x "$tmp"/bin/*
export PATH="$tmp/bin:$PATH" BASTION_RACINE_ESSAI="$R"

ssh-keygen -q -t ed25519 -N '' -C essai -f "$tmp/cle"
ssh-keygen -q -t ed25519 -N '' -C intrus -f "$tmp/intrus"
signer() { # CLE DOMAINE DOSSIER
	rm -f "$3/SHA256SUMS.sig"
	ssh-keygen -q -Y sign -f "$1" -n "$2" "$3/SHA256SUMS" 2>/dev/null
}
archive() { printf '%s/%s/vigilium-%s-linux-amd64.tar.gz' "$A" "$1" "$1"; }
for v in v0.1.0 v0.2.0 v0.3.0; do
	"$ici/../../outils/construire-archive.sh" --essai "$v" "$A/$v" >/dev/null
	signer "$tmp/cle" vigilium-release "$A/$v"
done
tar -xzf "$(archive v0.1.0)" -C "$tmp"
livre="$tmp/vigilium-v0.1.0"

# Installation de départ en v0.1.0, avec une unité personnalisée et une unité absente.
install -m 0755 "$livre/bastion" "$R/opt/bastion/bastion"
for f in mettre-a-jour.sh lib-maj.sh maj-systeme.sh test-restauration.sh telecharger-version.sh installer-version.sh verifier-bastion.sh regler-heure.sh; do
	install -m 0755 "$livre/deploy/scripts/$f" "$R/opt/bastion/$f"
done
cp "$livre"/deploy/systemd/bastion-gateway.service "$R/etc/systemd/system/"
printf 'Environment=BASTION_HOST=vrai-nom.exemple.lan\n' >"$R/etc/systemd/system/bastion-portal.service"
# Une base déjà configurée : comptes, cibles, autorisations... Le journal, lui, commence par la commande suivante.
python3 - "$ici/../../internal/db/testdata/base-v7.sql" "$R/var/lib/bastion/bastion.db" <<'P'
import sqlite3, sys
sql = ''.join(l for l in open(sys.argv[1], encoding='utf-8') if not l.startswith('INSERT INTO audit'))
sqlite3.connect(sys.argv[2]).executescript(sql)
P
BASTION_DATA="$R/var/lib/bastion" "$R/opt/bastion/bastion" user-add premier Premier >/dev/null 2>&1
chmod 0660 "$R/var/lib/bastion/bastion.db"
touch "$tmp/actif-bastion-gateway" "$tmp/actif-bastion-portal"

maj() { # REPONSE ARGUMENTS...
	local reponse="$1"
	shift
	printf '%s\n' "$reponse" | "$R/opt/bastion/mettre-a-jour.sh" "$@" >"$tmp/sortie" 2>&1
}
# Tout ce que la mise à jour pourrait changer, hors dossier des sauvegardes.
etat() {
	(cd "$R" && find opt etc var/lib -type f -exec stat -c '%n %a' {} + -exec sha256sum {} + | sort)
	ls "$tmp"/actif-*
}
version() { "$R/opt/bastion/bastion" version; }
lignes() { # DOSSIER : nombre de lignes du journal, lu sur une copie pour ne rien toucher
	local d
	d="$(mktemp -d -p "$tmp")"
	cp "$1"/bastion.db* "$d/"
	BASTION_DATA="$d" "$R/opt/bastion/bastion" audit-verify | tr -dc 0-9
}
dit() { grep -q "$1" "$tmp/sortie"; }
# Tout ce qui est réglé sur ce serveur : fichiers de /etc, enregistrements et contenu de la base. En sont exclus
# les unités livrées, vérifiées à part, le journal, et le compte que la simulation ajoute à chaque démarrage.
configuration() {
	local d
	(cd "$R" && find etc var/lib/bastion/recordings -type f ! -path 'etc/systemd/system/bastion-*.service' ! -path '*.timer' ! -path '*.path' \
		-exec stat -c '%n %a' {} + -exec sha256sum {} + | sort)
	d="$(mktemp -d -p "$tmp")"
	cp "$R"/var/lib/bastion/bastion.db* "$d/"
	python3 - "$d/bastion.db" <<'P'
import sqlite3, sys
d = sqlite3.connect(sys.argv[1])
for (t,) in d.execute("SELECT name FROM sqlite_master WHERE type='table' AND name<>'audit' ORDER BY name").fetchall():
    for l in d.execute(f'SELECT * FROM "{t}" ORDER BY 1,2' if t != 'throttle' else 'SELECT * FROM throttle').fetchall():
        if not (t == 'users' and l[1].startswith('u') and l[1][1:].isdigit()):
            print(t, l)
P
}
intact() { # QUOI MESSAGE REPONSE ARGUMENTS... : refus attendu, et rien n'a bougé
	local quoi="$1" message="$2" avant
	shift 2
	avant="$(etat)"
	! maj "$@" || echec "$quoi : accepté à tort"
	dit "$message" || echec "$quoi : message « $message » absent"
	[ "$(etat)" = "$avant" ] || echec "$quoi : quelque chose a changé"
	[ -z "$(find "$R/var/backups/bastion" -name '.travail.*' 2>/dev/null)" ] || echec "$quoi : dossier de travail laissé"
	ok "$quoi"
}

# ------------------------------------------------------------------------------ ce qui doit être refusé

intact "sans liste de signataires, tout est refusé" "est absent" v0.2.0 "$(archive v0.2.0)"
cp "$ici/../signataires-autorises" "$R/etc/bastion/signataires-autorises"
chmod 0644 "$R/etc/bastion/signataires-autorises"
sed -i '/^[^#]/d' "$R/etc/bastion/signataires-autorises"
intact "liste de signataires vide : refus" "est vide" v0.2.0 "$(archive v0.2.0)"
printf 'vigilium-release namespaces="vigilium-release" %s\n' "$(cut -d ' ' -f 1,2 "$tmp/cle.pub")" >>"$R/etc/bastion/signataires-autorises"

cp "$R/etc/bastion/signataires-autorises" "$tmp/signataires"
printf '* %s\n' "$(cut -d ' ' -f 1,2 "$tmp/intrus.pub")" >>"$R/etc/bastion/signataires-autorises"
intact "clé ajoutée sous le nom « * » : refus" "ligne inattendue" v0.2.0 "$(archive v0.2.0)"
cp "$tmp/signataires" "$R/etc/bastion/signataires-autorises"

chmod 0664 "$R/etc/bastion/signataires-autorises"
intact "liste de signataires modifiable par d'autres : refus" "modifiables que par lui" v0.2.0 "$(archive v0.2.0)"
chmod 0644 "$R/etc/bastion/signataires-autorises"

cp -R "$A/v0.2.0" "$A/faux"
faux="$A/faux/vigilium-v0.2.0-linux-amd64.tar.gz"
signer "$tmp/intrus" vigilium-release "$A/faux"
intact "signature d'une clé inconnue : refus" "signature refusée" v0.2.0 "$faux"
signer "$tmp/cle" git "$A/faux"
intact "signature faite pour un autre usage : refus" "signature refusée" v0.2.0 "$faux"
signer "$tmp/cle" vigilium-release "$A/faux"
echo x >>"$faux"
intact "archive modifiée après signature : refus" "empreinte refusée" v0.2.0 "$faux"
sha256sum "$faux" | sed 's|/.*/||' >"$A/faux/SHA256SUMS"
intact "empreinte recalculée sans la clé : refus" "signature refusée" v0.2.0 "$faux"
cp "$(archive v0.3.0)" "$faux"
sha256sum "$faux" | sed 's|/.*/||' >"$A/faux/SHA256SUMS"
signer "$tmp/cle" vigilium-release "$A/faux"
intact "contenu d'une autre version sous ce nom : refus" "" v0.2.0 "$faux"
cp "$(archive v0.2.0)" "$faux"
cat "$A/v0.2.0/SHA256SUMS" "$A/v0.3.0/SHA256SUMS" >"$A/faux/SHA256SUMS"
signer "$tmp/cle" vigilium-release "$A/faux"
intact "deux archives signées d'un coup : refus" "empreinte refusée" v0.2.0 "$faux"
rm "$A/faux/SHA256SUMS.sig"
intact "signature absente : refus" "SHA256SUMS.sig est absent" v0.2.0 "$faux"
echo 249 >"$tmp/systemd"
intact "dépendance trop ancienne : refus avant tout arrêt" "systemctl : version 249, il faut au moins 255" v0.2.0 "$(archive v0.2.0)"
intact "dépendance trop ancienne : --verifier le dit aussi" "dépendances à corriger" "" --verifier "$(archive v0.2.0)"
rm "$tmp/systemd"
sed -i 's/24.04/22.04/' "$R/etc/os-release"
intact "système jamais essayé : refus" "n'a pas été essayée sur ce système (ubuntu 22.04" v0.2.0 "$(archive v0.2.0)"
sed -i 's/22.04/24.04/' "$R/etc/os-release"
intact "confirmation non donnée : abandon" "Abandon" oui "$(archive v0.2.0)"

# ------------------------------------------------------------------------------ contrôle seul, puis succès

avant="$(etat)"
maj "" --verifier "$(archive v0.2.0)" || echec "--verifier refuse une bonne archive"
verifie "--verifier ne change rien" [ "$(etat)" = "$avant" ]

# Un serveur réglé par son administrateur.
mkdir -p "$R/etc/bastion/tls" "$R/etc/systemd/system/bastion-gateway.service.d" "$R/etc/systemd/system/bastion-portal.service.d" \
	"$R/etc/systemd/timesyncd.conf.d" "$R/var/lib/bastion/recordings"
for f in etc/bastion/vault-key etc/bastion/tls/cert.pem etc/bastion/tls/key.pem etc/bastion/annuaires.json etc/bastion.nft \
	etc/nftables.conf etc/systemd/timesyncd.conf.d/site.conf var/lib/bastion/recordings/1.rec; do
	echo "propre au site : $f" >"$R/$f"
done
chmod 0400 "$R/etc/bastion/vault-key"
chmod 0600 "$R/etc/bastion/tls/key.pem"
printf '[Service]\nEnvironment=BASTION_RESEAUX=10.20.0.0/16\n' >"$R/etc/systemd/system/bastion-gateway.service.d/override.conf"
printf '[Service]\nEnvironment=BASTION_HOST=vrai-nom.exemple.lan\n' >"$R/etc/systemd/system/bastion-portal.service.d/override.conf"

journal="$(lignes "$R/var/lib/bastion")"
reglee="$(configuration)"
verifie "configuration relevée : fichiers, réglages et base" [ "$(grep -cE '^etc/bastion/vault-key|override.conf [0-7]+$|^(grants|machines|accounts) ' <<<"$reglee")" = 10 ]
maj v0.2.0 "$(archive v0.2.0)" || echec "mise à jour normale"
configuration >"$tmp/apres"
diff <(printf '%s\n' "$reglee") "$tmp/apres" >&2 || echec "configuration modifiée par la mise à jour"
ok "toute la configuration est conservée : comptes, cibles, droits, réglages, clé, certificat, pare-feu"
verifie "v0.2.0 installée" [ "$(version)" = v0.2.0 ]
verifie "version inscrite dans etat.json" grep -q '"version":"v0.2.0"' "$R/var/lib/bastion/etat.json"
verifie "configuration du site préservée" grep -q vrai-nom.exemple.lan "$R/etc/systemd/system/bastion-portal.service"
verifie "unité modifiée signalée" dit "laissées telles quelles : bastion-portal.service"
verifie "unité absente installée" [ -f "$R/etc/systemd/system/bastion-maj.timer" ]
verifie "liste des dépendances installée" cmp -s "$ici/../dependances" "$R/opt/bastion/dependances"
verifie "droits de la base conservés" [ "$(stat -c %a "$R/var/lib/bastion/bastion.db")" = 660 ]
S1="$(find "$R/var/backups/bastion" -mindepth 1 -maxdepth 1 -name '2*')"
verifie "sauvegarde privée" [ "$(stat -c %a "$S1")" = 700 ]
verifie "aucun secret dans la sauvegarde" [ -z "$(find "$S1" -name '*key*' -o -name '*.pem')" ]
verifie "sauvegarde de la base d'avant" [ "$(lignes "$S1")" = "$journal" ]
verifie "sauvegarde restaurable" "$R/opt/bastion/test-restauration.sh" "$S1/bastion.db" "$R/opt/bastion/bastion"

intact "version plus ancienne : refus" "pas plus récente" v0.1.0 "$(archive v0.1.0)"
intact "même version : refus" "pas plus récente" v0.2.0 "$(archive v0.2.0)"

# ------------------------------------------------------------------------------ pannes

# La nouvelle version démarre, écrit dans la base, puis ne répond pas.
rm "$R/etc/systemd/system/bastion-maj.timer"
journal="$(lignes "$R/var/lib/bastion")"
echo v0.3.0 >"$tmp/panne"
/bin/sleep 1 # nom de sauvegarde à la seconde près
refuse "version en panne : la mise à jour échoue" maj v0.3.0 "$(archive v0.3.0)"
verifie "configuration conservée après un retour arrière" [ "$(configuration)" = "$reglee" ]
verifie "retour arrière annoncé" dit "retour arrière réussi"
verifie "ancienne version remise" [ "$(version)" = v0.2.0 ]
verifie "journal WAL de la version en panne écarté" [ ! -e "$R/var/lib/bastion/bastion.db-wal" ]
# Une ligne de plus : celle que la simulation écrit au redémarrage de l'ancienne version.
verifie "ancienne base remise" [ "$(lignes "$R/var/lib/bastion")" = $((journal + 1)) ]
verifie "etat.json d'avant remis" grep -q '"version":"v0.2.0"' "$R/var/lib/bastion/etat.json"
verifie "unité ajoutée puis retirée" [ ! -e "$R/etc/systemd/system/bastion-maj.timer" ]
verifie "services relancés" [ -e "$tmp/actif-bastion-portal" ]
rm "$tmp/panne"

# Un service compromis a laissé des liens vers la clé du coffre dans le dossier des données.
chmod 0600 "$R/etc/bastion/vault-key"
echo secret >"$R/etc/bastion/vault-key"
chmod 0400 "$R/etc/bastion/vault-key"
cle="$(stat -c '%u %a %s' "$R/etc/bastion/vault-key")"
ln -s "$R/etc/bastion/vault-key" "$R/var/lib/bastion/bastion.db-wal"
/bin/sleep 1
refuse "lien piégé à la place d'un fichier de la base : refus" maj v0.3.0 "$(archive v0.3.0)"
verifie "lien piégé : signalé" dit "pas un fichier ordinaire"
rm "$R/var/lib/bastion/bastion.db-wal"
echo v0.3.0 >"$tmp/panne"
ln -s "$R/etc/bastion/vault-key" "$R/var/lib/bastion/.bastion.db.retour"
/bin/sleep 1
refuse "retour arrière avec un lien piégé" maj v0.3.0 "$(archive v0.3.0)"
verifie "lien piégé : retour arrière réussi" dit "retour arrière réussi"
verifie "lien piégé : clé du coffre intacte" [ "$(stat -c '%u %a %s' "$R/etc/bastion/vault-key")" = "$cle" ]
verifie "lien piégé : la base est un vrai fichier" [ ! -L "$R/var/lib/bastion/bastion.db" ]
rm "$tmp/panne" "$R/var/lib/bastion/.bastion.db.retour"
rm -f "$R/etc/bastion/vault-key"

# Journal d'audit rompu : arrêt avant toute modification, services relancés.
cp "$R/var/lib/bastion/bastion.db" "$tmp/saine.db"
python3 - "$R/var/lib/bastion/bastion.db" <<'P'
import sqlite3, sys
d = sqlite3.connect(sys.argv[1])
for (t,) in d.execute("SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='audit'").fetchall():
    d.execute(f'DROP TRIGGER "{t}"')
d.execute("UPDATE audit SET detail='falsifié' WHERE id=1")
d.commit()
P
/bin/sleep 1
refuse "journal d'audit rompu : refus" maj v0.3.0 "$(archive v0.3.0)"
verifie "journal rompu : rien d'installé" dit "la version en place tourne de nouveau"
verifie "journal rompu : version inchangée" [ "$(version)" = v0.2.0 ]
cp "$tmp/saine.db" "$R/var/lib/bastion/bastion.db"
rm -f "$R"/var/lib/bastion/bastion.db-*

# ------------------------------------------------------------------------------ retour demandé

/bin/sleep 1
# L'affichage est coupé en plein travail (« | tee » interrompu), et le portail écoute ailleurs.
echo 10.0.0.5:8443 >"$tmp/ecoute"
echo 8443:10.0.0.5 >"$tmp/joignable"
(
	trap - PIPE
	printf 'v0.3.0\n' | "$R/opt/bastion/mettre-a-jour.sh" "$(archive v0.3.0)" 2>&1 | sed '/Arrêt des services/q;/Sauvegarde dans/q' >/dev/null
) || true
verifie "affichage coupé : la mise à jour va au bout" [ "$(version)" = v0.3.0 ]
verifie "affichage coupé : services actifs" [ -e "$tmp/actif-bastion-portal" ]
verifie "affichage coupé : rien ne traîne" [ -z "$(find "$R/var/backups/bastion" -name '.travail.*')" ]
rm "$tmp/ecoute" "$tmp/joignable"

cp -R "$S1" "$tmp/ailleurs"
printf '#!/bin/sh\ntouch "%s"\n' "$tmp/execute" >"$tmp/ailleurs/bastion"
intact "--revenir vers un dossier étranger : refus" "pas une sauvegarde de" REVENIR --revenir "$tmp/ailleurs"
verifie "--revenir n'a rien exécuté de ce dossier" [ ! -e "$tmp/execute" ]
/bin/sleep 1
maj REVENIR --revenir "$S1" || echec "retour demandé"
verifie "--revenir remet la version sauvegardée" [ "$(version)" = v0.1.0 ]
verifie "--revenir remet la base sauvegardée" [ "$(lignes "$R/var/lib/bastion")" = $(($(lignes "$S1") + 1)) ]
verifie "--revenir conserve la base remplacée" [ -n "$(find "$R/var/backups/bastion" -path '*base-remplacee/bastion.db')" ]
rm "$S1/complete"
intact "sauvegarde incomplète : refus" "pas une sauvegarde complète" REVENIR --revenir "$S1"

# ------------------------------------------------------------------------------ demande depuis le portail

# Le serveur est ici en v0.1.0. Le service de téléchargement ne voit que sa copie de la liste.
P=https://github.com/vigilium-project/Vigilium/releases
D="$R/var/lib/vigilium-maj/depot"
Q="$R/run/bastion-maj/demande.json"
E="$R/var/lib/vigilium-maj/resultat.json"
mkdir -p "$D" "$R/run/bastion-maj" "$tmp/credentials"
cp "$tmp/signataires" "$tmp/credentials/signataires"
telecharge() { CREDENTIALS_DIRECTORY="$tmp/credentials" "$R/opt/bastion/telecharger-version.sh" >"$tmp/sortie" 2>&1; }
installe() { "$R/opt/bastion/installer-version.sh" >"$tmp/sortie" 2>&1; }
demande() { printf '{"date":1,"demandeur":"%s","version":"%s"}\n' "${2:-alex}" "$1" >"$Q"; }
annonce() { grep -q "\"version\":\"$1\"" "$D/disponible.json"; }
resultat() { python3 -c 'import json, sys; r = json.load(open(sys.argv[1])); sys.exit(not all(str(r[k]) == v for k, v in (a.split("=", 1) for a in sys.argv[2:])))' "$E" "$@"; }

refuse "GitHub injoignable : échec" telecharge
echo "$P" >"$tmp/derniere"
refuse "aucune version publiée : échec" telecharge
echo "$P/tag/v0.2.0/../../x" >"$tmp/derniere"
refuse "adresse inattendue : échec" telecharge
echo "https://github.com/autre/depot/releases/tag/v0.2.0" >"$tmp/derniere"
refuse "autre dépôt : échec" telecharge
echo "$P/tag/v0.2.0" | tr '[:upper:]' '[:lower:]' >"$tmp/derniere" # GitHub ne distingue pas la casse du nom
mkdir -p "$A/pirate"
cp -R "$A/v0.2.0" "$A/pirate/v0.2.0"
signer "$tmp/intrus" vigilium-release "$A/pirate/v0.2.0"
echo pirate >"$tmp/source"
refuse "version signée par un inconnu : ignorée" telecharge
verifie "version signée par un inconnu : non proposée" [ ! -e "$D/disponible.json" ]
rm "$tmp/source"
verifie "nouvelle version : téléchargée" telecharge
verifie "nouvelle version : proposée" annonce v0.2.0
verifie "rien d'installé par le téléchargement" [ "$(version)" = v0.1.0 ]
verifie "rien ne traîne dans le dépôt" [ -z "$(find "$D" -name '.travail.*')" ]
: >"$tmp/telechargements"
verifie "déjà téléchargée : seulement recontrôlée" telecharge
verifie "déjà téléchargée : aucun téléchargement" [ ! -s "$tmp/telechargements" ]
echo x >>"$D/v0.2.0/vigilium-v0.2.0-linux-amd64.tar.gz"
verifie "archive abîmée sur place : reprise" telecharge
verifie "archive abîmée sur place : téléchargée de nouveau" [ -s "$tmp/telechargements" ]

# shellcheck disable=SC2016 # rien ne doit être interprété, ici comme dans le script
for c in 'v0.2.0; id' '../v0.2.0' '' '$(id)'; do
	demande "$c"
	avant="$(etat)"
	refuse "demande refusée : « $c »" installe
	verifie "demande refusée : retirée, rien ne change" [ ! -e "$Q" -a "$(etat)" = "$avant" ]
done
ln -s "$R/etc/bastion/signataires-autorises" "$Q"
refuse "demande en forme de lien : refusée" installe
verifie "demande en forme de lien : sa cible est intacte" cmp -s "$tmp/signataires" "$R/etc/bastion/signataires-autorises"

demande v0.3.0 # jamais téléchargée
refuse "version absente du dépôt : refusée" installe
verifie "version absente du dépôt : dit" resultat etat=refusee version=v0.3.0
/bin/sleep 1
echo v0.2.0 >"$tmp/panne"
demande v0.2.0
refuse "version en panne : échec" installe
verifie "version en panne : annulée, avec la cause" resultat etat=annulee demandeur=alex "message=les services ne répondent pas avec v0.2.0"
verifie "version en panne : la précédente tourne" [ "$(version)" = v0.1.0 ]
rm "$tmp/panne"
/bin/sleep 1
demande v0.2.0 'x","etat":"reussie'
verifie "demande valable : installée" installe
verifie "demande valable : version en place" [ "$(version)" = v0.2.0 ]
verifie "demande valable : résultat, demandeur suspect écarté" resultat etat=reussie version=v0.2.0 demandeur=inconnu
verifie "résultat lisible par le portail" [ "$(stat -c %a "$E")" = 644 ]
verifie "unité d'attente livrée" [ -f "$R/etc/systemd/system/bastion-version-installer.path" ]
demande v0.2.0
refuse "demande rejouée : refusée" installe
verifie "demande rejouée : rien n'a changé" resultat etat=refusee
verifie "après installation : plus rien à proposer" telecharge
verifie "après installation : version à jour annoncée" annonce v0.2.0
verifie "après installation : archive retirée" [ ! -e "$D/v0.2.0" ]

# La même recherche, demandée en ligne de commande.
verifie "--derniere, serveur à jour" maj "" --derniere
verifie "--derniere, serveur à jour : dit" dit "Vigilium est à jour : v0.2.0"
mv "$tmp/derniere" "$tmp/derniere.absente"
intact "--derniere, GitHub injoignable : refus" "recherche impossible" "" --derniere
echo "$P/tag/v0.3.0" >"$tmp/derniere"
intact "--derniere avec une archive : refus" "mettre-a-jour.sh --derniere" "" --derniere "$(archive v0.3.0)"
refuse "--derniere sans confirmation : abandon" maj non --derniere
verifie "--derniere sans confirmation : rien d'installé" [ "$(version)" = v0.2.0 ]
verifie "--derniere, contrôle seul" maj "" --verifier --derniere
verifie "--derniere, contrôle seul : rien d'installé" [ "$(version)" = v0.2.0 ]
/bin/sleep 1
verifie "--derniere confirmé : installée" maj v0.3.0 --derniere
verifie "--derniere confirmé : version en place" [ "$(version)" = v0.3.0 ]

# ------------------------------------------------------------------------------ vérification du serveur

V="$R/opt/bastion/verifier-bastion.sh"
J="$R/run/bastion-verifs/etat.json"
mkdir -p "${J%/*}" "$R/etc/bastion/tls" "$R/var/backups/vigilium-quotidien"
controle() { "$V" "$@" >"$tmp/sortie" 2>&1; }
point() { # NOM ETAT TEXTE : lit le résultat comme le portail, donc en JSON strict
	"$V" --json && python3 -c '
import json, sys
points = {p["nom"]: p for p in json.load(open(sys.argv[1]))["points"]}
p = points.get(sys.argv[2])
sys.exit(p is None or p["etat"] != sys.argv[3] or sys.argv[4] not in p["constat"] + p["faire"])
' "$J" "$@"
}
printf cle >"$R/etc/bastion/vault-key"
printf cle >"$R/etc/bastion/tls/key.pem"
touch "$R/var/backups/vigilium-quotidien/bastion-2026-01-01.db"
chmod 0400 "$R/etc/bastion/vault-key" "$R/etc/bastion/tls/key.pem"
chmod 0700 "$R/etc/bastion"
verifie "plus aucun service de temps : à surveiller" point "Heure du serveur" attention "ni chrony"
touch "$tmp/actif-systemd-timesyncd"
verifie "un seul serveur de temps, sans authentification : à surveiller" point "Heure du serveur" attention "apt install chrony"
touch "$tmp/actif-chrony"
touch "$tmp/nft-rate"
verifie "règles de pare-feu refusées : à corriger" point "Pare-feu" defaut "n'est plus filtré"
rm "$tmp/nft-rate"
verifie "serveur sain : rien à corriger" controle
verifie "serveur sain : heure et sa source" dit "synchronisée"
verifie "résultat pour le portail" point "Heure du serveur" ok synchronisée
verifie "résultat lisible par le portail" [ "$(stat -c %a "$J")" = 644 ]
echo no >"$tmp/heure"
refuse "horloge non synchronisée : à corriger" controle
verifie "horloge non synchronisée : dit, avec l'effet sur le TOTP" point "Heure du serveur" defaut TOTP
refuse "avant l'installation aussi" controle --prerequis
verifie "avant l'installation : l'heure est contrôlée" dit "horloge non synchronisée"
: >"$tmp/heure"
verifie "horloge illisible : jamais prise pour bonne" point "Heure du serveur" defaut illisible
echo yes >"$tmp/heure"
echo 249 >"$tmp/systemd"
verifie "dépendance trop ancienne : à corriger" point "Dépendances" defaut "systemctl : version 249"
rm "$tmp/systemd" "$tmp/actif-bastion-portal"
verifie "service arrêté : à corriger" point "Services" defaut "arrêtés : bastion-portal"
touch "$tmp/actif-bastion-portal"
chmod 0440 "$R/etc/bastion/vault-key"
verifie "clé du coffre trop ouverte : à corriger" point "Secrets du serveur" defaut "vault-key est accessible"
chmod 0400 "$R/etc/bastion/vault-key"
verifie "sauvegarde récente" point "Sauvegarde" ok "date de 0 h"
touch -d '-5 days' "$R/var/backups/vigilium-quotidien/bastion-2026-01-01.db"
verifie "sauvegarde qui n'avance plus : à corriger" point "Sauvegarde" defaut "date de 5 jours"
rm "$R/var/backups/vigilium-quotidien/bastion-2026-01-01.db"
verifie "aucune sauvegarde : à surveiller" point "Sauvegarde" attention "aucune sauvegarde"
verifie "recherche désactivée : simple information" point "Recherche sur GitHub" info "à la main"
touch "$tmp/sans-nft"
verifie "aucun pare-feu nftables : simple information" point "Pare-feu" info "n'en pose pas"
touch "$tmp/actif-systemd-resolved"
verifie "nom absent du DNS : à surveiller" point "Nom du bastion" attention "*.console.bastion.exemple.lan"
printf '%s\n' bastion.exemple.lan console.bastion.exemple.lan c1.console.bastion.exemple.lan >"$tmp/dns-connus"
verifie "nom présent dans le DNS" point "Nom du bastion" ok "sont dans le DNS"
verifie "certificat sans les noms des consoles : à surveiller" point "Noms du certificat" attention changer-nom.sh
touch "$tmp/recherche"
verifie "recherche active" point "Recherche sur GitHub" ok "une fois par jour"
touch "$tmp/recherche-ratee"
verifie "recherche en échec : la cause est donnée" point "Recherche sur GitHub" attention "GitHub ne répond pas"

# ------------------------------------------------------------------------------ durcissement du serveur

P="$R/opt/bastion/durcir-serveur.sh"
# Faux sshd : le premier réglage lu l'emporte, comme le vrai ; « sshd-refuse » lui fait rejeter le fichier.
cat >"$tmp/bin/sshd" <<'S'
#!/usr/bin/env bash
R="$BASTION_RACINE_ESSAI"
[ "$1" != -t ] || { [ ! -e "$R/../sshd-refuse" ]; exit; }
{
	cat "$R/etc/ssh/sshd_config.d/"*.conf 2>/dev/null
	printf '%s\n' 'PasswordAuthentication yes' 'KbdInteractiveAuthentication no' 'PermitRootLogin yes' 'X11Forwarding yes'
} | grep -v '^#' | tr '[:upper:]' '[:lower:]' | awk '!vu[$1]++'
S
# Faux sysctl : une valeur par fichier.
cat >"$tmp/bin/sysctl" <<'S'
#!/usr/bin/env bash
N="$BASTION_RACINE_ESSAI/../noyau"
case "$*" in
'-n '*) cat "$N/$2" 2>/dev/null ;;
'-q -w '*) echo "${3#*=}" >"$N/${3%%=*}" ;;
'-q -p '*) grep -v '^#' "$3" | while IFS== read -r c v; do echo "$v" >"$N/$c"; done ;;
esac
S
# shellcheck disable=SC2016 # à développer par le faux programme
printf '#!/bin/sh\ncat "$BASTION_RACINE_ESSAI"/etc/apt/apt.conf.d/* 2>/dev/null | grep "^$2 "\n' >"$tmp/bin/apt-config"
printf '#!/bin/sh\nexit 0\n' >"$tmp/bin/unattended-upgrade"
# shellcheck disable=SC2016
printf '#!/bin/sh\n[ "$1" = passwd ] && echo "$2:x:0:0::/root:/bin/bash"\n' >"$tmp/bin/getent.durcir"
mv "$tmp/bin/getent" "$tmp/bin/getent.dns"
mv "$tmp/bin/getent.durcir" "$tmp/bin/getent"
chmod +x "$tmp/bin/"{sshd,sysctl,apt-config,unattended-upgrade,getent}
mkdir -p "$tmp/noyau" "$R/root/.ssh"
echo 1 >"$tmp/noyau/kernel.kptr_restrict"
echo 2 >"$tmp/noyau/fs.suid_dumpable"
echo 1 >"$tmp/noyau/kernel.dmesg_restrict"
durcir() { # REPONSES [OPTION]
	local rep="$1"
	shift
	# shellcheck disable=SC2059 # les réponses portent leurs retours à la ligne
	printf "$rep" | env -u SUDO_USER "$P" "$@" >"$tmp/sortie" 2>&1
}
poses() { find "$R/etc/ssh" "$R/etc/sysctl.d" "$R/etc/apt" -type f 2>/dev/null | wc -l; }
verifie "SSH par mot de passe : signalé au portail" point "SSH du serveur" attention "durcir-serveur.sh"
verifie "correctifs automatiques coupés : simple information" point "Correctifs automatiques" info "désactivés"
verifie "durcir --voir : répond" durcir '' --voir
verifie "durcir --voir : ne change rien" [ "$(poses)" = 0 ]
verifie "durcir, tout refusé : passe" durcir 'non\nnon\nnon\n'
verifie "durcir, tout refusé : rien n'est posé" [ "$(poses)" = 0 ]
verifie "durcir sans clé SSH : le dit" dit "n'a pas de clé SSH"
ssh-keygen -q -t ed25519 -N '' -f "$tmp/cle-admin"
cp "$tmp/cle-admin.pub" "$R/root/.ssh/authorized_keys"
verifie "deuxième connexion ratée : répond" durcir 'OUI\nnon\nnon\nnon\n'
verifie "deuxième connexion ratée : SSH comme avant" [ "$(poses)" = 0 ]
verifie "entrée coupée pendant l'essai : passe" durcir 'OUI\n'
verifie "entrée coupée pendant l'essai : SSH comme avant" [ "$(poses)" = 0 ]
touch "$tmp/sshd-refuse"
refuse "réglage refusé par sshd : échec" durcir 'OUI\n'
verifie "réglage refusé par sshd : retiré" [ "$(poses)" = 0 ]
rm "$tmp/sshd-refuse"
verifie "durcir, tout accepté" durcir 'OUI\nOUI\nOUI\nOUI\n'
verifie "durcir, tout accepté : trois fichiers" [ "$(poses)" = 3 ]
verifie "SSH par clé : vu par le portail" point "SSH du serveur" ok "par clé seulement"
verifie "correctifs automatiques : vus par le portail" point "Correctifs automatiques" ok "s'installent seuls"
verifie "noyau durci" [ "$(cat "$tmp/noyau/"{fs.suid_dumpable,kernel.kptr_restrict} | tr '\n' ' ')" = "0 2 " ]
echo 0 >"$tmp/noyau/kernel.dmesg_restrict"
verifie "second passage : seulement ce qui manque" durcir 'OUI\n'
verifie "second passage : les premières valeurs d'avant restent" [ "$(grep -c '^#avant ' "$R/etc/sysctl.d/90-vigilium.conf") $(grep -c 'avant fs.suid_dumpable=2' "$R/etc/sysctl.d/90-vigilium.conf")" = "3 1" ]
verifie "retour en arrière" durcir '' --annuler
verifie "retour en arrière : plus aucun fichier, valeurs remises" [ "$(poses) $(cat "$tmp/noyau/"{fs.suid_dumpable,kernel.kptr_restrict} | tr '\n' ' ')" = "0 2 1 " ]
verifie "retour en arrière deux fois : sans effet" durcir '' --annuler
refuse "option inconnue refusée" durcir '' --autre
mv "$tmp/bin/getent.dns" "$tmp/bin/getent"
rm "$tmp/bin/sshd" "$tmp/bin/sysctl"

# ------------------------------------------------------------------------------ serveur de temps

H="$R/opt/bastion/regler-heure.sh"
C="$R/etc/chrony/sources.d"
code=0
regler() {
	code=0
	BASTION_DELAI_ESSAI=1 "$H" "$@" >"$tmp/sortie" 2>&1 || code=$?
	return "$code"
}
# Plus aucun message ne passe, comme après un « | head » terminé.
sortie_fermee() { BASTION_DELAI_ESSAI=1 "$H" "$@" 2>/dev/null >/dev/full; }
# Faux chronyc : l'horloge est réglée si le fichier temps-repond existe, par les serveurs qu'il nomme.
cat >"$tmp/bin/chronyc" <<'S'
#!/usr/bin/env bash
F="$BASTION_RACINE_ESSAI/../temps-repond"
case "$*" in
waitsync*) [ -e "$F" ] ;;
*sources)
	[ ! -e "$F" ] || while read -r s; do echo "^,*,$s,2,6,17,1"; done <"$F"
	[ ! -e "$F-mal" ] || while read -r s; do echo "^,?,$s,0,6,17,1"; done <"$F-mal"
	;;
esac
S
chmod +x "$tmp/bin/chronyc"
mkdir -p "$C" "$R/run/systemd/timesync"
echo "pool ubuntu nts" >"$C/ubuntu-ntp-pools.sources"
for s in '' '-x' 'a b' $'a\nallow' 'a;id' '../a'; do
	refuse "serveur de temps refusé : « ${s//$'\n'/ } »" regler "$s"
	verifie "mauvais usage : code 2" [ "$code" = 2 ]
done
verifie "serveur refusé : rien n'est écrit" [ "$(ls "$C")" = ubuntu-ntp-pools.sources ]
refuse "chrony, serveur muet : échec" regler ntp.exemple.lan
verifie "cause : nom non résolu" dit "DNS : aucun de ces noms"
echo ntp.exemple.lan >>"$tmp/dns-connus"
refuse "nom résolu, serveur muet : échec" regler ntp.exemple.lan
verifie "cause : UDP 123" dit "UDP 123 : aucune réponse"
echo ntp.exemple.lan >"$tmp/temps-repond-mal"
refuse "serveur lui-même pas à l'heure : échec" regler ntp.exemple.lan
verifie "cause : réponses non retenues" dit "chrony ne les retient pas"
rm "$tmp/temps-repond-mal"
verifie "serveur muet : réglage d'Ubuntu remis" [ "$(ls "$C")" = ubuntu-ntp-pools.sources ]
echo autre.exemple.lan >"$tmp/temps-repond"
refuse "horloge réglée par un autre serveur que celui demandé : échec" regler ntp1.exemple.lan
verifie "autre serveur : réglage d'Ubuntu remis" [ "$(ls -A "$C")" = ubuntu-ntp-pools.sources ]
printf '%s\n' ntp1.exemple.lan 2.ntp.ubuntu.com >"$tmp/temps-repond"
verifie "chrony, serveurs choisis : réglé" regler ntp1.exemple.lan 10.0.0.1
verifie "chrony : les deux serveurs, sans ceux d'Ubuntu" [ "$(cat "$C"/*.sources)" = $'server ntp1.exemple.lan iburst\nserver 10.0.0.1 iburst' ]
refuse "sortie fermée : échec" sortie_fermee ntp1.exemple.lan
verifie "sortie fermée : les deux serveurs restent" [ "$(ls -A "$C") $(grep -c . "$C/vigilium.sources")" = $'ubuntu-ntp-pools.sources.origine\nvigilium.sources 2' ]
rm "$tmp/temps-repond"
touch "$tmp/interrompre"
refuse "interrompu pendant l'attente : échec" regler ntp3.exemple.lan
rm "$tmp/interrompre"
verifie "interrompu : les deux serveurs sont remis" [ "$(ls -A "$C") $(grep -c 'ntp1\|10.0.0.1' "$C/vigilium.sources")" = $'ubuntu-ntp-pools.sources.origine\nvigilium.sources 2' ]
mkdir -p "$R/var/lib/chrony"
touch "$R/var/lib/chrony/192.0.2.1.nts" "$R/var/lib/chrony/chrony.drift"
echo "ancienne liste" >"$C/ubuntu-ntp-pools.sources"
refuse "changement vers un serveur muet, deux listes d'Ubuntu : échec" regler ntp3.exemple.lan
verifie "les deux listes d'Ubuntu sont remises" [ "$(cat "$C/ubuntu-ntp-pools.sources" "$C/ubuntu-ntp-pools.sources.origine")" = $'ancienne liste\npool ubuntu nts' ]
rm "$C/ubuntu-ntp-pools.sources"
refuse "changement vers un serveur muet : échec" regler ntp2.exemple.lan
verifie "changement raté : le serveur précédent est remis" grep -q ntp1 "$C/vigilium.sources"
refuse "serveurs publics injoignables : échec" regler --public
verifie "serveurs publics injoignables : les serveurs choisis restent seuls" [ "$(ls "$C")" = $'ubuntu-ntp-pools.sources.origine\nvigilium.sources' ]
verifie "serveurs publics injoignables : les clés NTS reviennent" [ -e "$R/var/lib/chrony/192.0.2.1.nts" ]
echo 2.ntp.ubuntu.com >>"$tmp/dns-connus"
cat >"$tmp/bin/timeout" <<'S'
#!/bin/bash
# « timeout N bash -c ... SERVEUR 4460 » et « openssl s_client » ne sortent pas de la machine d'essai.
R="$BASTION_RACINE_ESSAI/.."
case "$*" in
*' 4460') [ -e "$R/nts-ouvert" ] ;;
*s_client*) cat "$R/nts-ouvert" ;;
*) shift && exec "$@" ;;
esac
S
chmod +x "$tmp/bin/timeout"
refuse "serveurs publics, TCP 4460 fermé : échec" regler --public
verifie "cause : TCP 4460" dit "NTS : la sortie TCP 4460"
echo "Verification error: certificate is not yet valid" >"$tmp/nts-ouvert"
refuse "serveurs publics, date fausse : échec" regler --public
verifie "cause : écart de date" dit "écart de date"
echo "Verification: OK" >"$tmp/nts-ouvert"
refuse "serveurs publics, UDP 123 fermé : échec" regler --public
verifie "cause : UDP 123, une fois NTS négocié" dit "UDP 123 : aucune réponse"
rm "$tmp/bin/timeout"
echo fr.pool.ntp.org >>"$tmp/dns-connus"
echo fr.pool.ntp.org >"$tmp/temps-repond"
verifie "repli sur le pays : réglé" regler --pays FR
verifie "repli sur le pays : ses serveurs seuls, ceux d'Ubuntu mis de côté" [ "$(cat "$C"/*.sources)" = "pool fr.pool.ntp.org iburst maxsources 4" ]
verifie "repli sur le pays : dit que l'heure n'est pas authentifiée" dit "n'est PAS authentifiée"
echo pool.ntp.org >"$tmp/temps-repond"
verifie "pays sans serveur inscrit : liste mondiale" regler --pays ZZ
for s in '' F FRA '../' ; do
	refuse "pays refusé : « $s »" regler --pays "$s"
	verifie "pays refusé : code 2" [ "$code" = 2 ]
done
regler ntp1.exemple.lan || true
echo 2.ntp.ubuntu.com >"$tmp/temps-repond"
verifie "serveurs publics, Ubuntu 26.04 : réglé" regler --public
verifie "clés NTS gardées effacées : l'essai passe bien par TCP 4460" [ "$(ls "$R/var/lib/chrony")" = chrony.drift ]
verifie "Ubuntu 26.04 : sa propre liste, seule" [ "$(cat "$C"/*)" = "pool ubuntu nts" ]
rm "$C/ubuntu-ntp-pools.sources"
verifie "serveurs publics, Ubuntu 24.04 : réglé" regler --public
verifie "Ubuntu 24.04 : quatre serveurs, tous authentifiés" [ "$(grep -c '^pool [1-4]\.ntp\.ubuntu\.com iburst maxsources 1 nts prefer$' "$C/vigilium.sources")" = 4 ]
rm -r "$R/etc/chrony"
rm "$tmp/temps-repond"
touch "$R/run/systemd/timesync/synchronized" # laissé par l'ancien réglage : ne prouve rien
refuse "timesyncd, serveur muet : échec" regler ntp.exemple.lan
verifie "timesyncd, serveur muet : rien ne reste" [ ! -e "$R/etc/systemd/timesyncd.conf.d/vigilium.conf" ]
touch "$tmp/temps-repond"
refuse "timesyncd : pas de serveurs publics authentifiés" regler --public
verifie "timesyncd : chrony proposé" dit "apt install chrony"
verifie "timesyncd, serveur choisi : réglé" regler ntp.exemple.lan
verifie "timesyncd : serveur écrit" grep -qx 'NTP=ntp.exemple.lan' "$R/etc/systemd/timesyncd.conf.d/vigilium.conf"

# ------------------------------------------------------------------------------ serveur DNS interne

F="$R/etc/systemd/resolved.conf.d/vigilium.conf"
cat >"$tmp/dns.py" <<'S'
# Un serveur DNS qui refuse tout : il suffit à prouver qu'il répond.
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1], flush=True)
while True:
    q, a = s.recvfrom(512)
    s.sendto(q[:2] + b"\x81\x05" + q[4:], a)
S
python3 "$tmp/dns.py" >"$tmp/dns-port" &
dns_pid=$!
trap 'kill "$dns_pid" 2>/dev/null || true; rm -rf "$tmp"' EXIT
until [ -s "$tmp/dns-port" ]; do /bin/sleep 0.1; done
BASTION_PORT_DNS_ESSAI="$(cat "$tmp/dns-port")"
export BASTION_PORT_DNS_ESSAI
dns() {
	code=0
	"$R/opt/bastion/regler-dns.sh" "$@" >"$tmp/sortie" 2>&1 || code=$?
	return "$code"
}
for s in 'exemple.lan' '192.0.2' '192.0.2.10;id' $'192.0.2.10\nDNSSEC=no' '--autre'; do
	refuse "serveur DNS refusé : « ${s//$'\n'/ } »" dns "$s"
	verifie "serveur DNS refusé : code 2" [ "$code" = 2 ]
done
refuse "domaine refusé" dns 127.0.0.1 $'exemple.lan\nDNS=192.0.2.66'
verifie "domaine refusé : rien n'est écrit" [ ! -e "$F" ]
echo archive.ubuntu.com >>"$tmp/dns-connus"
verifie "serveur DNS interne, domaine en .local : réglé" dns 127.0.0.1 Entreprise.local
verifie "le domaine .local est envoyé au DNS" [ "$(grep -v '^#' "$F")" = $'[Resolve]\nDNS=127.0.0.1\nDomains=entreprise.local' ]
verifie "domaine inconnu de ce serveur : dit" dit "ne connaît pas le domaine entreprise.local"
echo systemd-resolved >"$tmp/refuse-redemarrage"
refuse "réglage refusé par systemd-resolved : échec" dns 127.0.0.1 exemple.lan
rm "$tmp/refuse-redemarrage"
verifie "échec : l'ancien réglage est remis" grep -qx 'Domains=entreprise.local' "$F"
kill "$dns_pid"
wait "$dns_pid" 2>/dev/null || true
refuse "serveur DNS muet : échec" dns 127.0.0.1 exemple.lan
verifie "serveur DNS muet : rien n'est changé" grep -qx 'Domains=entreprise.local' "$F"
verifie "réglage retiré" dns --retirer
verifie "réglage retiré : plus de fichier" [ ! -e "$F" ]

# ------------------------------------------------------------------------------ nom du bastion

T="$R/etc/bastion/tls"
S="$R/etc/systemd/system/bastion-portal.service.d/installation.conf"
nommer() { # REPONSE [NOM]
	local reponse="$1"
	shift
	printf '%s\n' "$reponse" | BASTION_DELAI_ESSAI=1 "$R/opt/bastion/changer-nom.sh" "$@" >"$tmp/sortie" 2>&1
}
etat_nom() { cat "$T/cert.pem" "$T/key.pem" "$S" "$R/etc/bastion/installation.conf" | sha256sum; }
certificat() { # NOMS : certificat auto-signé comme ceux d'avant la v0.10.0
	rm -f "$T"/*.pem
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3 -subj "/CN=Vigilium" \
		-addext "subjectAltName=$1" -keyout "$T/key.pem" -out "$T/cert.pem" 2>/dev/null
}
mkdir -p "${S%/*}"
printf '[Service]\nEnvironment=BASTION_HOST=bastion.exemple.lan\nEnvironment=BASTION_AUTRE=garde\n' >"$S"
printf 'NOM=bastion.exemple.lan\nDNS=\n' >"$R/etc/bastion/installation.conf"
certificat DNS:bastion.exemple.lan,DNS:console.bastion.exemple.lan
avant="$(etat_nom)"
for s in 192.0.2.7 bastion 'a.b;id' $'a.lan\nX=1' '../a.lan'; do
	refuse "nom refusé : « ${s//$'\n'/ } »" nommer OUI "$s"
done
refuse "sans confirmation : refusé" nommer NON bastion.exemple.lan
verifie "refus : rien n'a changé" [ "$(etat_nom)" = "$avant" ]
verifie "même nom : certificat refait" nommer OUI bastion.exemple.lan
verifie "même nom : chaque équipement est couvert" certificat_couvre "$T/cert.pem" bastion.exemple.lan
verifie "ancien certificat et sa clé gardés, réservés à root" [ "$(stat -c %a "$R"/etc/bastion/avant-nom-* "$R"/etc/bastion/avant-nom-*/tls/key.pem | tr '\n' ' ')" = "700 600 " ]
avant="$(etat_nom)"
verifie "même nom, certificat complet : rien à changer" nommer '' bastion.exemple.lan
verifie "rien à changer : dit, rien de modifié" [ "$(dit "Rien à changer" && etat_nom)" = "$avant" ]
/bin/sleep 1 # la copie de sécurité porte la date, à la seconde
refuse "nouveau nom, portail muet : échec" nommer OUI nouveau.exemple.lan
verifie "portail muet : ancien nom et ancien certificat remis" [ "$(etat_nom)" = "$avant" ]
verifie "portail muet : le retour est dit" dit "sont remis : le portail répond"
echo bastion.exemple.lan >"$tmp/hote-impose"
/bin/sleep 1
refuse "nom imposé par un autre réglage : échec" nommer OUI nouveau.exemple.lan
verifie "nom imposé : tout est remis" [ "$(etat_nom)" = "$avant" ]
rm "$tmp/hote-impose"
echo nouveau.exemple.lan >"$tmp/nom-servi"
/bin/sleep 1
verifie "nouveau nom : réussi" nommer OUI nouveau.exemple.lan
verifie "nouveau nom : prévient pour les clés FIDO2" dit FIDO2
verifie "nouveau nom : enregistrements DNS à créer" dit '*.console.nouveau.exemple.lan'
verifie "nouveau nom : ligne hosts pour un essai" dit '192.0.2.5 nouveau.exemple.lan console.nouveau.exemple.lan c1.console'
verifie "nouveau nom : les autres réglages restent" grep -qx 'Environment=BASTION_AUTRE=garde' "$S"
verifie "nouveau nom : réponses de l'installation à jour" grep -qx 'NOM=nouveau.exemple.lan' "$R/etc/bastion/installation.conf"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3 -subj "/CN=Autorité" -keyout "$tmp/ac.key" -out "$tmp/ac.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=nouveau" -keyout "$T/key.pem.neuf" -out "$tmp/demande" 2>/dev/null
rm -f "$T/key.pem" "$T/cert.pem"
mv "$T/key.pem.neuf" "$T/key.pem"
openssl x509 -req -in "$tmp/demande" -CA "$tmp/ac.pem" -CAkey "$tmp/ac.key" -days 3 -out "$T/cert.pem" \
	-extfile <(echo "subjectAltName=DNS:nouveau.exemple.lan,DNS:console.nouveau.exemple.lan") 2>/dev/null
avant="$(etat_nom)"
/bin/sleep 1
refuse "certificat d'une autorité : OUI ne suffit pas" nommer OUI nouveau.exemple.lan
verifie "certificat d'une autorité : gardé" [ "$(etat_nom)" = "$avant" ]
verifie "certificat d'une autorité : remplacé si confirmé" nommer REMPLACER nouveau.exemple.lan

# ------------------------------------------------------------------------------ pays et fuseau

Z=/usr/share/zoneinfo
verifie "pays par son code ou son nom" [ "$(for p in fr France Belgique 'United States'; do pays_connu "$p" "$Z"; done | tr '\n' ' ')" = "FR FR BE US " ]
refuse "pays inconnu" pays_connu Atlantide "$Z"
verifie "un seul fuseau pour la France" [ "$(fuseaux FR "$Z")" = Europe/Paris ]
verifie "plusieurs fuseaux pour le Canada" [ "$(fuseaux CA "$Z" | wc -l)" -gt 3 ]

printf '\n%d contrôles réussis\n' "$n"
