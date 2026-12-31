#!/usr/bin/env bash
# Signale les liens externes des documents qui ne répondent plus. Ne fait jamais échouer : un site tiers
# peut refuser les robots ou être en panne, à une personne de juger.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1

morts=0
# Sont écartés : les blocs de code, les adresses d'exemple ou privées, et les modèles à compléter.
# shellcheck disable=SC2016 # accents graves litteraux, voulus
while read -r url; do
	code="$(curl -sS -L -o /dev/null -w '%{http_code}' --connect-timeout 15 --max-time 40 --retry 2 "$url" 2>/dev/null)"
	case "$code" in
	2?? | 429) ;;
	*)
		echo "::warning::lien sans réponse ($code) : $url"
		morts=$((morts + 1))
		;;
	esac
done < <(git ls-files '*.md' ':!internal' | while read -r f; do
	awk '/^ *```/ { code = !code; next } !code' "$f"
done | sed 's/`[^`]*`//g' | grep -oE 'https://[A-Za-z0-9./?=&%_#~+:-]*[A-Za-z0-9/_#=-]' |
	grep -vE '^https://([^/]*(exemple|example|localhost|\.test)|[0-9.]+([:/]|$))' | sort -u)
echo "Liens externes sans réponse : $morts."
