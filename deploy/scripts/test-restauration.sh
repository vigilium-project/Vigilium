#!/usr/bin/env bash
# Vérifie qu'une sauvegarde de la base se restaure et que son journal est intact,
# SANS toucher à la production : tout se passe dans un dossier temporaire jeté à la fin.
#
# Usage :
#   deploy/scripts/test-restauration.sh /sauvegarde/bastion-AAAA-MM-JJ.db [/opt/bastion/bastion]
#
# À faire aussi, et au moins une fois pour de bon, hors de ce script :
#   - restaurer la clé du coffre gardée hors ligne (/etc/bastion/vault-key) ;
#   - restaurer les enregistrements (archive recordings) et le certificat TLS.
# Sans la clé du coffre, une sauvegarde de la base est inexploitable.
set -euo pipefail

sauv="${1:?chemin de la sauvegarde .db attendu}"
bin="${2:-/opt/bastion/bastion}"

[ -r "$sauv" ] || { echo "sauvegarde illisible : $sauv" >&2; exit 1; }
[ -x "$bin" ] || { echo "binaire introuvable : $bin" >&2; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cp "$sauv" "$tmp/bastion.db"

echo "== Intégrité SQLite =="
# « backup » relit toute la base et contrôle son intégrité, celle de l'original et celle de la copie.
BASTION_DATA="$tmp" "$bin" backup "$tmp/relue.db"

echo "== Journal d'audit =="
BASTION_DATA="$tmp" "$bin" audit-verify

echo "== Restauration vérifiée (copie temporaire jetée) =="
