# Référentiel des tests

Ce qui est testé, comment le rejouer, et ce que ces tests ne prouvent pas. Les résultats à jour sont ceux de la page
[Actions](https://github.com/vigilium-project/vigilium/actions/workflows/controles.yml) du dépôt : aucun n'est recopié ici.

> [!IMPORTANT]
> Aucun audit externe indépendant n'a été réalisé. Des tests réussis montrent que le comportement prévu est respecté, pas
> qu'il n'existe aucune faille.

## Contrôles automatiques

Rejoués sur chaque pull request, chaque fusion et chaque lundi. Une pull request ne fusionne que s'ils réussissent tous.

| Contrôle | Ce qu'il vérifie | Rejouer |
| --- | --- | --- |
| Format, analyse et tests | Mise en forme, analyse statique, tests unitaires et d'intégration avec détection d'accès concurrents | [Commandes](../CONTRIBUTING.md#tester) |
| Scripts et mise à jour | Scripts, documentation fidèle au code, mise à jour, refus et retour arrière, installation en collant les guides, archive reproductible | `bash deploy/scripts/test-maj.sh`, `bash outils/verifier-doc.sh` |
| Failles connues et secrets | Failles publiées dans les dépendances appelées, secrets dans tout l'historique | govulncheck et gitleaks, voir `.github/workflows/controles.yml` |
| Veille quotidienne | Failles publiées depuis, sur `main` et sur la dernière version publiée ; données au hasard chaque samedi | `.github/workflows/veille.yml` |
| Parcours complet dans un navigateur | Comptes, droits, sessions VNC, SSH et web, mot de passe lu dans un TeamPass simulé, transferts de fichiers, conditions par groupe, déblocage, relecture, journal | `bash test/lancer.sh` |
| Droits des pages de contrôle | Tableau de bord, alertes, recherche, fiche de session et export : chaque rôle ne reçoit que ce qu'il peut lire ; empreinte de l'export, formules neutralisées | `go test ./internal/portal` |

## Contrôles de sécurité

- **Contrôles internes** : analyse CodeQL, recherche de failles connues et de secrets, tests automatisés des refus (droits,
  origine des requêtes, adresses interdites, empreinte modifiée, signature invalide).
- **Entrées malformées** : trois tests de fuzzing sur le protocole VNC, ci-dessous.
- **Non fait** : test d'intrusion externe. Il est exigé avant la `v1.0.0`.

Un rapport d'audit brut n'est pas publié : il peut décrire une faille non corrigée. Les limites qui restent sont dans le
[modèle de sécurité](architecture/security.md#6-limites-connues).

## Vérifications à lancer à la main

Avant une version, ou après un changement dans les protocoles :

```bash
# Entrées malformées ; idem FuzzFilter et FuzzRecevoir
go test ./internal/rfb -run '^$' -fuzz '^FuzzConnect$' -fuzztime=30s

# Endurance, avec test/env.sh lancé dans <dossier> et un écran qui bouge
DISPLAY=:9 xterm -e 'while :; do date +%N; sleep 0.02; done' &
go run ./test/endurance -dossier <dossier> -duree 1m
go run ./test/endurance -dossier <dossier> -pannes
```

| Test | Résultat attendu | Limite |
| --- | --- | --- |
| Fuzzing | Aucun plantage, aucune nouvelle entrée en échec | Durée courte ; ne couvre que le VNC |
| Endurance (`-duree`) | Aucune erreur du serveur, aucune session restée ouverte en base, mémoire stable | Quelques « trop de sessions ouvertes » sont normales : l'essai se tient au plafond |
| Pannes (`-pannes`) | Reprise après l'arrêt d'un service, journal d'audit intact | Une seule machine, sans vraie coupure réseau |

## Restauration, mise à jour et retour arrière

| Test | Commande | Limite |
| --- | --- | --- |
| Une sauvegarde se restaure et son journal est intact | `deploy/scripts/test-restauration.sh` avec le chemin de la sauvegarde. Avec la [clé du coffre](procedures/backup.md#vérifier), contrôle aussi qu'elle ouvre tous les secrets | Ne contrôle pas les enregistrements : faire l'[essai complet](procedures/restore.md#essai-complet) |
| Restauration réelle : base, clé et enregistrements remis sur un serveur neuf, puis code accepté, session SSH ouverte avec le mot de passe du coffre et enregistrement relu | `go test ./internal/gateway -run Restauration` | Cible SSH simulée |
| Charge : 200 requêtes web en cours, une session VNC et une session SSH s'ouvrent et répondent | `go test ./internal/gateway -run Sature` | Une seule machine, cibles simulées |
| Mise à jour, refus d'une version piégée, retour arrière | `bash deploy/scripts/test-maj.sh` | `systemctl` et `curl` sont simulés |
| Guides d'installation et de mise à jour collés tels quels | `test/procedure.py`, **sur une machine jetable seulement** | GitHub est simulé ; la clé de signature est une clé d'essai |

## Ce qui n'est pas couvert

- Les équipements réels et un vrai TeamPass : voir la [compatibilité](compatibility.md).
- Le transfert de fichiers avec un vrai poste UltraVNC : poste simulé et x11vnc seulement.
- La fenêtre du navigateur qui choisit un dossier du poste : l'essai la remplace par un dossier privé du navigateur.
- L'affichage dans Firefox et Safari, et la lecture par un lecteur d'écran : le parcours automatique utilise Chromium.
- La résistance à une saturation volontaire du réseau.
- La configuration de chaque installation : pare-feu, segmentation, annuaire, messagerie.
