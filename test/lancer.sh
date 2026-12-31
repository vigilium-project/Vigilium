#!/bin/bash
# Démarre un environnement neuf, joue le parcours, arrête ce qui a été démarré.
set -u
cd "$(dirname "$0")" || exit
export HOTE=bastion.localhost # pour un navigateur, portail et consoles sont du même site, comme en vrai (« localhost » seul ne l'est pas) ; aucun DNS à régler
W=$(mktemp -d "${TMPDIR:-/tmp}/bastion-essai.XXXXXX"); echo "dossier : $W"
./env.sh "$W" > "$W/env.log" 2>&1 & E=$!
for _ in $(seq 120); do [ -f "$W/ready" ] && break; sleep 0.5; done
[ -f "$W/ready" ] || { cat "$W"/*.log; kill $E; exit 1; }
node e2e.mjs "$W" "$@"; R=$?
grep -h '"level":"ERROR"' "$W"/gateway.log "$W"/portal.log
kill -INT $E 2>/dev/null; kill $E 2>/dev/null; wait $E 2>/dev/null
exit $R
