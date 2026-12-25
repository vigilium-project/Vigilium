#!/usr/bin/env bash
# Contrôle que la documentation suit le code : bash outils/verifier-doc.sh
#
#   - les liens et ancres entre documents existent ;
#   - chaque variable BASTION_ lue par le code est décrite, et l'inverse ;
#   - chaque commande du programme et chaque événement du journal est décrit, et l'inverse ;
#   - la version du schéma et la liste des paquets d'ARCHITECTURE.md sont à jour ;
#   - les fichiers cités dans le dépôt existent.
set -euo pipefail
cd "$(dirname "$0")/.."
export LC_ALL=C.UTF-8

fautes=0
faute() {
	printf 'ÉCHEC  %s\n' "$*" >&2
	fautes=$((fautes + 1))
}

mapfile -t docs < <(git ls-files --cached --others --exclude-standard '*.md' | grep -v '^internal/')

# ancres FICHIER : les ancres que GitHub donne aux titres (hors blocs de code).
ancres() {
	awk '/^ *```/ { code = !code; next } !code && /^#+ / { sub(/^#+ +/, ""); print tolower($0) }' "$1" |
		sed -E 's/\[([^]]*)\]\([^)]*\)/\1/g; s/[^[:alnum:] _-]//g; s/ /-/g'
}

for f in "${docs[@]}"; do
	while read -r lien; do
		case "$lien" in http://* | https://* | mailto:* | '') continue ;; esac
		chemin="${lien%%#*}"
		cible="$f"
		[ -z "$chemin" ] || cible="$(realpath -m --relative-to=. "$(dirname "$f")/$chemin")"
		if [ ! -e "$cible" ]; then
			faute "$f : lien vers un fichier absent : $lien"
		elif [[ "$lien" == *'#'* ]] && ! ancres "$cible" | grep -qxF -- "${lien#*#}"; then
			faute "$f : ancre absente : $lien"
		fi
	done < <(awk '/^ *```/ { code = !code; next } !code' "$f" |
		grep -oE '\]\([^) ]+\)|(src|srcset)="[^"]+"' | sed -E 's/^\]\(//; s/\)$//; s/^(src|srcset)="//; s/"$//')
	# Fichiers du dépôt cités entre accents graves.
	# shellcheck disable=SC2016 # accents graves littéraux
	while read -r chemin; do
		[ -e "$chemin" ] || faute "$f : fichier cité absent : $chemin"
	done < <(grep -oE '`(deploy|outils|test|docs|internal|cmd)/[A-Za-z0-9_./-]+`' "$f" | tr -d '`' | sort -u)
done

lues="$(git grep -hoE '(env|envInt|envMiB|envBool|Getenv)\("BASTION_[A-Z_]+"' -- 'cmd/*.go' 'internal/*.go' ':!*_test.go' |
	grep -oE 'BASTION_[A-Z_]+' | sort -u)"
decrites="$(grep -oE 'BASTION_[A-Z_]+' CONFIGURATION.md | sort -u)"
for v in $lues; do grep -qx "$v" <<<"$decrites" || faute "CONFIGURATION.md ne décrit pas $v"; done
for v in $decrites; do
	git grep -q "$v" -- cmd internal deploy/scripts || faute "CONFIGURATION.md décrit $v, que rien ne lit"
done

# shellcheck disable=SC2013 # un mot par ligne
for c in $(sed -n '/^const usage/,/^`/p' cmd/bastion/main.go | grep -oE '[a-z]+(-[a-z]+)+|backup|version|genkey' | sort -u); do
	grep -qE "(^|[^a-z-])$c([^a-z-]|\$)" INSTALLATION.md docs/administration/*.md docs/procedures/*.md ||
		faute "commande jamais décrite : $c"
done

# Un motif de logs.md se termine parfois par *, par exemple `cible.*`.
# shellcheck disable=SC2016 # accents graves littéraux
mapfile -t motifs < <(grep -oE '`[a-z]+(\.[a-z_]+)*(\.\*|\*)?`' docs/administration/logs.md | tr -d '`' | grep -F . | sort -u)
evenements="$(git grep -hoE '"[a-z]+(\.[a-z]+)*\.[a-z_]+"' -- 'cmd/*.go' 'internal/*.go' ':!*_test.go' ':!internal/rotation' | tr -d '"' |
	grep -E '^(acces|action|autorisation|certificat|cible|cle|compte|connexion|enregistrement|groupe|maj|motdepasse|plage|role|secret|session|smtp|ssh|totp|utilisateur)\.' |
	grep -v exemple | sort -u)"
for e in $evenements; do
	trouve=
	# shellcheck disable=SC2053 # comparaison à un motif, voulue
	for m in "${motifs[@]}"; do [[ "$e" == $m ]] && trouve=1 && break; done
	[ -n "$trouve" ] || faute "logs.md ne décrit pas l'événement $e"
done
for m in "${motifs[@]}"; do
	case "$m" in *'*' | console.* | *.conf) continue ;; esac
	grep -qxF -- "$m" <<<"$evenements" || faute "logs.md décrit $m, que rien n'écrit"
done

schema="$(sed -n 's/^const latestVersion = //p' internal/db/db.go)"
grep -qF "(${schema:?} aujourd'hui)" ARCHITECTURE.md || faute "ARCHITECTURE.md n'annonce pas le schéma $schema"
for p in internal/*/; do
	grep -qF "\`${p%/}\`" ARCHITECTURE.md || faute "ARCHITECTURE.md ne cite pas ${p%/}"
done

[ "$fautes" = 0 ] || exit 1
echo "Documentation cohérente : ${#docs[@]} documents, $(wc -w <<<"$lues") variables."
