# CLAUDE.md — contexte du projet pour une IA

Ce fichier donne à un assistant IA le contexte nécessaire pour faire évoluer ce projet
en gardant sa sécurité et sa fiabilité. Un informaticien peut fournir ce fichier et le
code à une IA pour développer des mises à jour. Le guide humain complet est
[`ARCHITECTURE.md`](ARCHITECTURE.md), complété par [`CONTRIBUTING.md`](CONTRIBUTING.md).

## But du projet

Un bastion d'administration : point d'accès unique, contrôlé et tracé vers des
équipements sensibles (postes via VNC, serveurs via SSH, cartes d'administration via
console web HTTPS). Code Go, un seul binaire (`cmd/bastion`) lancé sous deux rôles.
Langue du code, des commentaires et de la documentation : **français**.

Statut : projet en développement, fourni sans garantie. **Ne jamais présenter Vigilium comme
validé ou certifié** : aucun audit de sécurité externe n'a encore eu lieu. Il est recommandé
avant un usage en production.

## Architecture (résumé)

- `bastion-gateway` détient la **clé du coffre**, ouvre les sessions vers les cibles et
  enregistre la sortie. `bastion-portal` sert l'interface web HTTPS et ne détient
  **jamais** la clé du coffre. Ils partagent une base SQLite (STRICT + WAL) et se parlent
  par une socket Unix.
- Droits dans `internal/access` : `Features` (bits par autorisation) et `Perms` (niveaux
  par rôle). `access.Check` revalide pendant toute la session.
- Détail de chaque paquet : « Organisation du code » dans `ARCHITECTURE.md`.

## Règles de sécurité à ne jamais casser

Toute modification doit préserver ces invariants (détaillés en section 2 de
`docs/architecture/security.md`) :

1. Le portail ne charge jamais la clé du coffre ; seul lien portail → passerelle = la
   socket Unix.
2. Anti-SSRF systématique : tout accès à une cible passe par `dialPort` / `InNetworks`,
   jamais relâché. Les réseaux viennent du compte cible ; tout accès **web**, avec ou
   sans compte, doit en plus être dans la plage des équipements, écrite et scellée par la seule passerelle (page
   Paramètres), ou dans `BASTION_RESEAUX` tant qu'elle n'a jamais été réglée ; un sceau faux vaut refus,
   une plage vide aussi (échec fermé). Seule exception : ni l'une ni l'autre jamais réglée, les réseaux du
   compte valent seuls. Aucun secret ne change de destination sans être ressaisi (cible, SMTP, TeamPass).
   La boucle locale et les adresses non « global unicast » restent bloquées dans tous les cas.
3. Validation des cibles par épinglage d'empreinte (certificats des consoles web, clé d'hôte SSH) ;
   refus par défaut, sauf une clé SSH jamais validée : signalée à l'écran et au journal, pas bloquée (choix explicite) ;
   jamais de vérification TLS/SSH désactivée.
4. Console web isolée sur un sous-domaine dédié, un par équipement (`cN.console.`) quand le DNS et le certificat
   le permettent ; aucune API du portail sous l'origine console ; aucun
   changement d'état par GET, requêtes d'une autre origine refusées (`memeOrigine`, `memeConsole`).
5. Décision d'accès prise côté passerelle (`access.Check`) : rôle, groupe, autorisation
   active et plage horaire, plus le facteur frais (TOTP ou code e-mail selon la configuration
   du compte), le motif et les durées exigés par l'autorisation. Le facteur est tranché côté
   passerelle (`facteurFrais`), jamais par le portail, et l'accès accordé est scellé (`internal/gateway/preuve.go`) : une
   ligne sans sceau ne vaut rien. Pas d'approbation de tiers. Le déblocage
   exceptionnel hors plage n'est accordé que sur MFA renouvelé, borné, enregistré et journalisé,
   et exigé côté passerelle, jamais portail seul. Une console web n'est pas filmée : son relevé au journal, obligatoire, tient lieu
   d'enregistrement.
6. Journal d'audit en chaîne de hachage : n'écrire que par `audit.Log`.
7. Enregistrer la sortie, jamais les frappes ; dossier des enregistrements en `0700`,
   réservé à la passerelle.
8. CSP stricte partout ; seul `style-src` est assoupli pour xterm (pages SSH et rejeu),
   `script-src` reste strict.

Une IA qui propose un changement touchant un de ces points doit l'expliquer et le
signaler clairement, pas le contourner.

## Construire et tester

- Version de Go figée : `go1.27.5`. Construire : `GOTOOLCHAIN=go1.27.5 go build ./cmd/bastion`.
- Avant toute livraison, tout doit être au vert : `gofmt -l .` (rien), `go vet ./...`,
  `go build ./...`, `go test -race ./...`.
- Vérifications poussées : parcours e2e (`bash test/lancer.sh`), fuzzing
  (`internal/rfb`), endurance (`test/endurance`). Voir `CONTRIBUTING.md`.
- Ne jamais rendre un travail en prétendant que les tests passent sans les avoir lancés.
  Rapporter fidèlement un échec.

## Conventions

- **Migrations de base additives uniquement** (ajout de colonne ou de table), versionnées
  par `PRAGMA user_version` dans `internal/db` ; pas de rétro-migration (le retour arrière
  est la restauration de la sauvegarde). Couvrir chaque migration par un test.
- Une nouvelle fonction d'accès doit être **exigée côté passerelle**, pas seulement cachée
  côté portail.
- Commits et documentation en français, clairs.
- Ne jamais versionner de secret, mot de passe, clé privée, certificat sensible ou donnée confidentielle.
- Ne jamais publier d'adresse IP interne réelle, de nom de serveur, de nom d'entreprise ou d'adresse email personnelle.
- Mise à jour applicative : règles de la section 3 de `docs/architecture/security.md`. Signature vérifiée avant toute extraction, clé privée jamais sur GitHub ni sur un serveur, lancement et confirmation par une personne. Toute modification de `deploy/scripts/mettre-a-jour.sh`, `lib-maj.sh`, `telecharger-version.sh`, `installer-version.sh` (même dossier) ou `.github/workflows/publier.yml` se teste (`bash deploy/scripts/test-maj.sh`) et se signale dans la pull request.
- Une nouvelle commande utilisée par un script, ou un nouveau système essayé, s'ajoute à `deploy/dependances` : la mise à jour le contrôle avant d'agir.
- Passer par une pull request, jamais de poussée directe sur `main`. Actions GitHub épinglées par empreinte.
- Tout changement visible met à jour le document concerné dans la même pull request (tableau de
  `CONTRIBUTING.md`), contrôlé par `bash outils/verifier-doc.sh`.
- Mettre à jour `CHANGELOG.md` à chaque version (numéros `vX.Y.Z` ; `v1.0.0` seulement après un test d'intrusion externe).

## Ne pas inventer

Ne jamais inventer une information technique, une référence réglementaire, une preuve, une
validation ou un résultat d'audit. Distinguer les faits vérifiés, les hypothèses et les
recommandations. Signaler ce qui manque avant de décider.
