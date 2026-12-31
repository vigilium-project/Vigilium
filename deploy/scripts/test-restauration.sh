#!/usr/bin/env bash
# Vérifie qu'une sauvegarde de la base se restaure et que son journal est intact,
# SANS toucher à la production : tout se passe dans un dossier temporaire jeté à la fin.
#
# Usage :
#   deploy/scripts/test-restauration.sh /sauvegarde/bastion-AAAA-MM-JJ.db [/opt/bastion/bastion] [CLÉ]
#
# CLÉ : la clé du coffre gardée hors ligne, dans un fichier, ou « - » pour la donner sur l'entrée standard.
# Avec elle, le script contrôle aussi qu'elle ouvre tous les secrets de la sauvegarde, sans en afficher aucun.
#
# À faire aussi, et au moins une fois pour de bon, hors de ce script : la restauration complète, avec les
# enregistrements (archive recordings) et le certificat TLS.
set -euo pipefail

sauv="${1:?chemin de la sauvegarde .db attendu}"
bin="${2:-/opt/bastion/bastion}"
cle="${3:-}"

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

echo "== Clé du coffre =="
if [ -n "$cle" ]; then
	"$bin" vault-verify "$tmp/relue.db" "$cle"
else
	echo "non contrôlée : donner la clé gardée hors ligne en troisième argument"
fi

echo "== Restauration vérifiée (copie temporaire jetée) =="
