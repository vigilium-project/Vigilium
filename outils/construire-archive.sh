#!/usr/bin/env bash
# Construit l'archive d'une version : outils/construire-archive.sh [--essai] vX.Y.Z DOSSIER
#
# Reproductible : le même commit donne la même archive, octet pour octet, sur GitHub comme sur un
# poste. C'est ce qui permet de contrôler, avant de signer, que GitHub a bien compilé ce code-là.
#
# --essai accepte des fichiers non commités. L'archive obtenue ne doit pas être publiée.
set -euo pipefail
umask 022
export LC_ALL=C TZ=UTC

essai=0
if [ "${1:-}" = --essai ]; then
	essai=1
	shift
fi
version="${1:?version attendue, par exemple v1.2.3}"
mkdir -p "${2:?dossier de sortie attendu}"
sortie="$(cd "$2" && pwd)"
cd "$(dirname "$0")/.."

# shellcheck source=deploy/scripts/lib-maj.sh
. deploy/scripts/lib-maj.sh
nom="vigilium-$version"
version_archive "$nom-linux-amd64.tar.gz" >/dev/null || {
	echo "version invalide : $version (attendu : v1.2.3 ou v1.2.3-rc.1)" >&2
	exit 1
}
if [ "$essai" = 0 ] && [ -n "$(git status --porcelain)" ]; then
	echo "des fichiers ne sont pas commités : l'archive ne correspondrait à aucun commit" >&2
	exit 1
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
racine="$tmp/$nom"
mkdir "$racine" "$racine/licences"

# Compilation indépendante du poste : version de Go figée, ni chemin local ni bibliothèque système.
GOTOOLCHAIN="$(sed -n 's/^go /go/p' go.mod)"
export GOTOOLCHAIN GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0 GOFLAGS=-mod=readonly GOWORK=off GOEXPERIMENT=
commit="$(git rev-parse HEAD)"
go build -trimpath -buildvcs=false -ldflags "-s -w -buildid= -X main.version=$version -X main.commit=$commit" \
	-o "$racine/bastion" ./cmd/bastion

git ls-files deploy docs '*.md' ':!CLAUDE.md' ':!test' ':!internal' ':!.github' | while read -r f; do
	mkdir -p "$racine/$(dirname "$f")"
	cp "$f" "$racine/$f"
done

# Composants et licences : l'inventaire vient du binaire lui-même, les textes des modules compilés.
cp LICENSE "$racine/LICENSE"
go version -m "$racine/bastion" | sed "1s|.*|$nom, commit $commit|" >"$racine/COMPOSANTS.txt"
cp "$(go env GOROOT)/LICENSE" "$racine/licences/go.txt"
# Le même inventaire au format CycloneDX. Il part dans l'archive : SHA256SUMS ne doit citer qu'elle.
go version -m "$racine/bastion" | python3 -I outils/sbom.py "$version" "$racine/SBOM.cdx.json"
go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' ./cmd/bastion | sort -u |
	while read -r module dossier; do
		licence="$(find "$dossier" -maxdepth 1 -type f \( -iname 'licen[cs]e*' -o -iname 'copying*' \) | sort | head -n 1)"
		[ -n "$licence" ] || {
			echo "licence introuvable pour $module" >&2
			exit 1
		}
		cp "$licence" "$racine/licences/$(tr / _ <<<"$module").txt"
	done
ui=internal/portal/ui/static
cp "$ui/novnc/LICENSE.txt" "$racine/licences/novnc.txt"
cp "$ui/novnc/LICENSE.MPL-2.0" "$racine/licences/novnc-MPL-2.0.txt"
cp "$ui/novnc/MODIFICATIONS.txt" "$racine/licences/novnc-modifications.txt"
cp "$ui/novnc/vendor/pako/LICENSE" "$racine/licences/pako.txt"
cp "$ui/xterm/LICENSE" "$racine/licences/xterm.txt"
cp "$ui/fonts/OFL.txt" "$racine/licences/ibm-plex-OFL.txt"
cp "$ui/fonts/Inter-OFL.txt" "$racine/licences/inter-OFL.txt"
cp "$ui/icones/LICENSE" "$racine/licences/lucide.txt"

# Droits, ordre, propriétaire et dates fixés : rien ne dépend du poste ni de l'heure.
find "$racine" -type d -exec chmod 0755 {} +
find "$racine" -type f -exec chmod 0644 {} +
chmod 0755 "$racine/bastion" "$racine"/deploy/scripts/*.sh
tar -C "$tmp" --format=ustar --sort=name --owner=0 --group=0 --numeric-owner \
	--mtime="@$(git log -1 --format=%ct)" -cf - "$nom" | gzip -9n >"$sortie/$nom-linux-amd64.tar.gz"
cd "$sortie"
sha256sum "$nom-linux-amd64.tar.gz" >SHA256SUMS
cat SHA256SUMS
