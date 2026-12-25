#!/usr/bin/env bash
# Contrôle de sécurité à passer chaque mois, et avant toute mise en service.
#
# Non destructif : il ne fait que lire, compiler et tester le code. À lancer
# depuis le dossier du code source. La version de Go est figée (GOTOOLCHAIN).
set -euo pipefail

export GOTOOLCHAIN=go1.27.5 # version de Go figée : pas de récupération d'une autre version

echo "== Format (gofmt) =="
mal="$(gofmt -l .)"
if [ -n "$mal" ]; then
	echo "fichiers mal formatés :"
	echo "$mal"
	exit 1
fi

echo "== Analyse statique (go vet) =="
go vet ./...

echo "== Tests avec détecteur de concurrence (go test -race) =="
go test -race ./...

echo "== Failles connues des dépendances (govulncheck) =="
# govulncheck a besoin d'un accès réseau (base vuln.go.dev).
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...

echo "== Tout est passé =="
