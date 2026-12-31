#!/usr/bin/env bash
# Contrôle une version publiée comme le fait un serveur : bash outils/verifier-publication.sh [vX.Y.Z]
# Sans version : la dernière publiée. N'installe rien et n'écrit rien sur GitHub.
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=deploy/scripts/lib-maj.sh
. deploy/scripts/lib-maj.sh

publications="${PUBLICATIONS:-https://github.com/vigilium-project/Vigilium/releases}"
arreter() {
	printf 'ERREUR : %s\n' "$*" >&2
	exit 1
}
telecharger() {
	curl -fsS --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 5 --retry-all-errors \
		--connect-timeout 20 --max-time 900 --max-filesize 209715200 -L "$@"
}

version="${1:-}"
if [ -z "$version" ]; then
	adresse="$(telecharger -o /dev/null -w '%{url_effective}' "$publications/latest")" || arreter "GitHub ne répond pas"
	version="${adresse##*/}"
fi
nom="vigilium-$version-linux-amd64.tar.gz"
version_archive "$nom" >/dev/null || arreter "version non reconnue : $version"
signataires_valables deploy/signataires-autorises || arreter "liste des signataires vide ou inattendue"

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
for f in SHA256SUMS SHA256SUMS.sig "$nom"; do
	telecharger -o "$tmp/$f" "$publications/download/$version/$f" || arreter "$version : $f absent ou illisible"
done
verifier_signature deploy/signataires-autorises "$tmp/SHA256SUMS" "$tmp/SHA256SUMS.sig" ||
	arreter "$version : signature refusée"
verifier_empreinte "$tmp" "$nom" || arreter "$version : l'archive ne correspond pas à SHA256SUMS"
echo "Version $version : signature et empreinte conformes."
