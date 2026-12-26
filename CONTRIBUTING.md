# Contribuer à Vigilium

Les défauts, idées et corrections sont bienvenus. Pour une faille, suivre [SECURITY.md](SECURITY.md), jamais un
ticket.

Lire d'abord [l'architecture](ARCHITECTURE.md) et les
[règles de sécurité à ne jamais casser](docs/architecture/security.md#2-règles-de-sécurité-à-ne-jamais-casser). Une
modification qui touche l'une d'elles doit le dire clairement dans sa pull request.

## Déroulement

1. Ouvrir un ticket pour un défaut ou une évolution, sauf correction évidente.
2. Travailler sur une branche courte, partie de `main` : `corrige/...`, `ajoute/...`, `doc/...`.
3. Ouvrir une pull request. **On ne pousse jamais directement sur `main`.**
4. Fusionner quand les quatre contrôles sont au vert et la relecture faite.

## Environnement

Go, dans la version figée par `go.mod` (`GOTOOLCHAIN=go1.27.5`). Pour le parcours complet : Node.js, Playwright
(`npm ci --prefix test`), `tigervnc-standalone-server`, `tigervnc-tools`, `xterm` et `imagemagick`.

```bash
go build ./cmd/bastion
bash test/env.sh /tmp/vigilium-essai      # bastion d'essai, https://localhost:8443
```

## Tester

```bash
gofmt -l .                              # ne doit rien lister
go vet ./...
go test -race ./...
bash deploy/scripts/test-maj.sh         # si deploy/ ou outils/ ont changé
bash test/lancer.sh                     # si l'interface ou les sessions ont changé
```

GitHub rejoue ces contrôles, avec la recherche de failles connues et de secrets. Ne jamais annoncer un test réussi
sans l'avoir lancé.

Vérifications plus poussées, avant une version ou après un changement dans les protocoles :

```bash
# Entrées malformées ; idem FuzzFilter et FuzzRecevoirFichier
go test ./internal/rfb -run '^$' -fuzz '^FuzzConnect$' -fuzztime=30s

# Endurance, avec test/env.sh lancé dans <dossier>
go run ./test/endurance -dossier <dossier> -duree 1m
go run ./test/endurance -dossier <dossier> -pannes
```

En charge, l'outil d'endurance compte des erreurs du côté du client à la fermeture. Ce qui importe : aucune erreur
du serveur, et aucune session restée ouverte en base.

## Règles de code

- Code, commentaires, commits et documentation en français. Seuls les noms de fichiers usuels restent en anglais.
- Une nouvelle dépendance se justifie dans la pull request.
- **Droit d'accès** : ajouter un bit dans `access.Features` et le faire exiger par la **passerelle**. Masquer un
  bouton dans le portail ne protège rien.
- **Migration de base** : uniquement des ajouts. Ajouter l'entrée `migrations[v]`, augmenter `latestVersion`, mettre
  à jour le schéma neuf, et couvrir par un test dans `internal/db`. `TestMigrationGardeTout` vérifie en plus qu'aucune
  donnée d'une base antérieure n'est perdue ni changée.
- **Chaîne de mise à jour** (`mettre-a-jour.sh`, `lib-maj.sh`, `telecharger-version.sh`, `installer-version.sh`,
  `verifier-bastion.sh`, `regler-heure.sh`, `installer.sh`, `publier.yml`) : test obligatoire, et mention dans la pull request.
- Aucun secret, aucune adresse interne réelle, aucun nom de serveur ou d'entreprise : ni dans le code, ni dans un
  ticket, ni sur une capture. Utiliser `exemple.lan` et `10.0.0.0/8`.

## Documentation

Une documentation qui ne correspond plus au code est pire qu'une documentation incomplète. **Chaque changement
visible met à jour le document concerné, dans la même pull request.**

| Changement | Document |
| --- | --- |
| Tout changement visible | [CHANGELOG.md](CHANGELOG.md) |
| Variable, réglage | [CONFIGURATION.md](CONFIGURATION.md) |
| Page ou bouton du portail | [USAGE.md](USAGE.md), et les captures du README, refaites par `bash test/captures.sh` |
| Port ou flux réseau | [docs/architecture/network.md](docs/architecture/network.md), `deploy/bastion.nft` |
| Composant, dépendance, schéma de base | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Rôle, permission, commande | [docs/administration/users-and-roles.md](docs/administration/users-and-roles.md) |
| Événement du journal | [docs/administration/logs.md](docs/administration/logs.md) |
| Limite levée ou découverte | [SECURITY.md](SECURITY.md#limites-connues) |
| Unité, script, chemin | [INSTALLATION.md](INSTALLATION.md) et `docs/procedures/`. Leurs blocs se collent **tels quels** : pas de valeur à remplacer, pas d'éditeur à ouvrir. `test/procedure.py` les rejoue |

`bash outils/verifier-doc.sh` contrôle les liens, et que chaque variable, chaque commande et chaque document sont
bien décrits. Il refuse aussi, dans les guides d'installation et de mise à jour, un bloc qui ne se colle pas tel quel.

## Licence

Une contribution est proposée sous la licence du projet, [AGPL-3.0](LICENSE). N'apporter que du code dont on détient
les droits ou dont la licence est compatible.

Publier une version : [docs/procedures/release.md](docs/procedures/release.md). Régler le dépôt GitHub :
[docs/procedures/github.md](docs/procedures/github.md).
