#!/usr/bin/env bash
# Échoue si une tâche des contrôles n'est pas exigée avant fusion : bash outils/verifier-regles.sh
#
# Compare les noms des tâches de controles.yml à .github/rulesets/main.json. La règle active sur GitHub
# est une copie de ce fichier, réimportée à la main : elle n'est pas lue ici.
set -euo pipefail
cd "$(dirname "$0")/.."

controles=.github/workflows/controles.yml
regles=.github/rulesets/main.json

# Un nom par tâche, ou son identifiant si elle n'en a pas : c'est le nom que GitHub attend.
taches="$(awk '
	function sortir() { if (id != "") print (nom != "" ? nom : id); id = nom = "" }
	/^[^ #]/ { sortir(); dans = /^jobs:/; next }
	dans && /^  [A-Za-z0-9_-]+:/ { sortir(); id = $1; sub(/:$/, "", id); next }
	dans && /^    name:/ { sub(/^    name: */, ""); gsub(/^["\x27]|["\x27]$/, ""); nom = $0 }
	END { sortir() }' "$controles")"
exigees="$(jq -r '.rules[] | select(.type == "required_status_checks") | .parameters.required_status_checks[].context' "$regles")"
[ -n "$taches" ] || { echo "ÉCHEC  aucune tâche lue dans $controles" >&2; exit 1; }

fautes=0
while read -r tache; do
	grep -qxF -- "$tache" <<<"$exigees" || { echo "ÉCHEC  tâche non exigée avant fusion : $tache" >&2; fautes=1; }
done <<<"$taches"
# L'inverse bloquerait toute fusion : GitHub attendrait un contrôle qui ne vient jamais.
while read -r tache; do
	grep -qxF -- "$tache" <<<"$taches" || { echo "ÉCHEC  contrôle exigé que rien ne joue : $tache" >&2; fautes=1; }
done <<<"$exigees"
[ "$fautes" = 0 ] || exit 1
echo "Contrôles exigés avant fusion : $(wc -l <<<"$taches")."
