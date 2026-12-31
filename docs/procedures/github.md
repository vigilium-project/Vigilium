# Régler le dépôt GitHub

Pour l'administrateur du dépôt. Ces réglages ne sont pas dans le code : les refaire après avoir créé un dépôt, et les
relire une fois par an. GitHub déplace parfois ses menus ; les noms ci-dessous sont ceux de décembre 2026.

## 1. Protéger `main` et les versions

Les règles sont écrites dans deux fichiers, à importer tels quels. Avec un compte GitHub gratuit, elles ne
s'appliquent qu'à un dépôt **public**.

1. *Settings*, puis *Rulesets*, *New ruleset*, *Import a ruleset*.
2. Choisir `.github/rulesets/main.json`, relire, puis *Create*.
3. Recommencer avec `.github/rulesets/versions.json`.

| Règle | Effet |
| --- | --- |
| `main` | Ni suppression, ni réécriture de l'historique, ni poussée directe : tout passe par une pull request |
| `main` | Fusion impossible si l'un des cinq contrôles échoue, si la branche est en retard ou si une remarque reste ouverte |
| `versions` | Une étiquette `v*` ne peut être ni déplacée ni supprimée |

Personne n'y échappe, administrateur compris. Aucune approbation n'est exigée, car GitHub interdit d'approuver sa
propre pull request : avec un second mainteneur, passer `required_approving_review_count` à 1.

**Vérifier** : la page *Rulesets* montre deux règles actives, et une pull request d'essai affiche les cinq contrôles
comme obligatoires.

Une tâche ajoutée à `controles.yml` s'ajoute aussi à `main.json`, ce que contrôle `outils/verifier-regles.sh`. Le fichier ne
change pas la règle active : supprimer l'ancienne, puis réimporter, une fois la tâche passée au vert.

## 2. Sécurité

Dans *Settings*, menu de gauche, section *Security and quality*, page *Advanced Security*, cliquer sur *Enable* en
face de chaque réglage :

| Réglage | Pourquoi |
| --- | --- |
| *Private vulnerability reporting* | Bouton *Report a vulnerability*, annoncé dans [SECURITY.md](../../SECURITY.md#signaler-une-faille). Dépôt public seulement |
| *Dependabot alerts* et *Dependabot security updates* | Alerte et correctif proposé dès qu'une faille est publiée dans une dépendance |
| *Secret Protection* (anciennement *Secret scanning*) | Cherche les secrets reconnus dans tout l'historique et alerte |
| *Push protection*, affiché sous *Secret Protection* | Refuse une poussée qui contient un secret reconnu |

Dans *Settings*, *Actions*, *General* : sous *Workflow permissions*, le jeton en lecture seule ; et *Require approval
for all external contributors*, pour qu'aucun contrôle ne se lance sur le code d'un inconnu sans accord.

Dans *Settings*, *General*, *Releases* : *Enable release immutability*, si l'option est proposée.

## 3. Ce qui tourne tout seul

| Quand | Quoi |
| --- | --- |
| Chaque pull request, chaque fusion | Les cinq contrôles de `.github/workflows/controles.yml` |
| Chaque lundi | Les mêmes, dont govulncheck : une faille peut être publiée sans que le code ait bougé |
| Chaque semaine | Les liens externes de la documentation. Informatif : un site en panne ne bloque pas une fusion |
| Chaque version publiée | *Vérifier la publication* : signature et empreinte de l'archive, comme le fait un serveur |
| Chaque semaine | Dependabot propose les nouvelles versions des dépendances, une semaine au moins après leur sortie. Les correctifs de sécurité n'attendent pas |

Une pull request de Dependabot se relit comme une autre. Rien n'est fusionné automatiquement.
GitHub suspend les contrôles programmés d'un dépôt public resté 60 jours sans activité : les réactiver dans *Actions*.

## 4. Présenter le dépôt

Sur la page d'accueil du dépôt, roue dentée à droite de *About* :

- *Description* : « Bastion d'administration auto-hébergé : accès VNC, SSH et consoles web, contrôlés, enregistrés et
  journalisés. »
- *Topics* : `bastion`, `ssh`, `vnc`, `novnc`, `privileged-access`, `audit-log`, `self-hosted`, `golang`, `security`.

Ne rien y écrire qui laisse croire à une certification ou à un audit externe.
