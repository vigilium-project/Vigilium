#!/usr/bin/env bash
# Compte les mises à jour Ubuntu en attente, dont celles de sécurité, et écrit le résultat
# dans un petit fichier JSON que le portail lit pour son bandeau d'état.
#
# Lancé chaque jour par bastion-maj.timer, en tant que root (apt-get update a besoin des
# privilèges). NE MODIFIE RIEN sur le système : il rafraîchit seulement le catalogue et
# simule la mise à niveau pour compter. Les correctifs ne sont JAMAIS appliqués ici ; ils le
# sont par l'administrateur, dans une fenêtre de maintenance (apt full-upgrade).
set -euo pipefail

sortie="${BASTION_MAJ_SYSTEME:-/var/lib/bastion/maj-systeme.json}"
export DEBIAN_FRONTEND=noninteractive LC_ALL=C

apt-get update -qq || true

total=0
securite=0

if [ -x /usr/lib/update-notifier/apt-check ]; then
	# apt-check écrit « total;securité » sur la sortie d'erreur. C'est la source la plus fiable.
	compte="$(/usr/lib/update-notifier/apt-check 2>&1 || true)"
	total="${compte%%;*}"
	securite="${compte##*;}"
else
	# Repli : simulation de mise à niveau. Les lignes « Inst ... -security ... » sont les
	# correctifs de sécurité (heuristique, suffit pour l'affichage).
	if sim="$(apt-get -s -o Debug::NoLocking=true dist-upgrade 2>/dev/null)"; then
		total="$(printf '%s\n' "$sim" | grep -c '^Inst ' || true)"
		securite="$(printf '%s\n' "$sim" | grep '^Inst ' | grep -c -- '-security' || true)"
	fi
fi

# Garde-fou : des entiers, jamais vides.
case "$total" in '' | *[!0-9]*) total=0 ;; esac
case "$securite" in '' | *[!0-9]*) securite=0 ;; esac

# Les services écrivent aussi dans ce dossier. noclobber crée le fichier avec ses droits définitifs et
# refuse un fichier ou un lien déjà là : un service compromis ne peut pas faire écrire root ailleurs.
umask 022
set -o noclobber
tmp="${sortie}.$$.${RANDOM}${RANDOM}"
printf '{"securite":%d,"total":%d,"calcule":%d}\n' "$securite" "$total" "$(date +%s)" >"$tmp"
mv -fT "$tmp" "$sortie" # écriture atomique : le portail ne lit jamais un fichier à moitié écrit
