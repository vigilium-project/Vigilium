#!/usr/bin/env bash
# Écrit les notes d'une version, tirées de CHANGELOG.md : outils/notes-version.sh v1.2.3
# Échoue si la version n'y est pas décrite : on ne publie pas une version sans dire ce qu'elle change.
set -euo pipefail
version="${1:?version attendue}"
fichier="$(dirname "$0")/../CHANGELOG.md"
if grep -qF "## $version (en préparation)" "$fichier"; then
	echo "$version est encore « en préparation » dans CHANGELOG.md : y mettre la date" >&2
	exit 1
fi
notes="$(awk -v titre="## $version " '
	/^## / { dedans = (index($0 " ", titre) == 1); next }
	dedans' "$fichier")"
[ -n "${notes//[[:space:]]/}" ] || {
	echo "CHANGELOG.md n'a pas de section « ## $version »" >&2
	exit 1
}
printf '%s\n' "$notes"
