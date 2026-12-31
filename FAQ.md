# Questions fréquentes

## Général

**À quoi sert un bastion ?**
À regrouper l'administration des équipements sensibles derrière un seul point d'entrée, où l'on décide qui accède à
quoi, où l'on trace, et où l'on peut couper. Sans lui, chaque équipement a ses mots de passe partagés et ses
propres journaux.

**Vigilium est-il prêt pour la production ?**
Le projet est en développement et n'a pas été audité par un tiers indépendant. L'essayer sur une machine isolée, lire les
[limites connues](docs/architecture/security.md#6-limites-connues), et faire réaliser un audit avant un usage en production.

**Est-il certifié, ou conforme à NIS 2 ou à l'ISO 27001 ?**
Non. Un outil ne rend pas conforme à lui seul. Vigilium peut contribuer à des mesures comme le contrôle d'accès, la
traçabilité et l'authentification forte ; la conformité s'évalue sur toute l'organisation.

**Est-ce gratuit ?**
Oui, sous licence [AGPL-3.0](LICENSE). On peut l'utiliser, y compris en entreprise. Qui le distribue, ou propose par
le réseau une version modifiée, doit en fournir le code source.

## Utilisation

**Faut-il installer un logiciel sur les postes des techniciens ?**
Non, un navigateur à jour suffit. Sur les cibles, un serveur VNC ou SSH doit déjà fonctionner.

**Peut-on ouvrir un Windows en RDP ?**
Non. Un poste ou un serveur Windows s'atteint en VNC.

**La personne devant le poste est-elle prévenue de la prise en main ?**
Cela dépend du serveur VNC du poste : la demande d'accord se règle dans UltraVNC, pas dans le bastion.

**L'utilisateur voit-il le mot de passe de la cible ?**
Non en VNC et SSH : la passerelle le fournit elle-même. Pour une console web, l'utilisateur saisit ses propres
identifiants sur la page de l'équipement.

**Pourquoi un avertissement « Clé SSH jamais validée » ?**
Personne n'a encore comparé la clé de ce serveur avec celle lue sur place : rien ne prouve que c'est la bonne machine. La connexion
reste possible. Un administrateur la valide [sur la fiche de la cible](USAGE.md#déclarer-une-cible).

**Les frappes sont-elles enregistrées ?**
Non. L'enregistrement garde ce qui s'affiche. Un mot de passe affiché en clair à l'écran y figure donc.

**Pourquoi un code est-il encore demandé alors que j'ai une clé FIDO2 ?**
La clé remplace le code à la connexion. Le code reste demandé pour une session dont l'autorisation l'exige et pour un
déblocage exceptionnel.

**Peut-on recevoir le code par e-mail au lieu du TOTP ?**
Oui, si l'administrateur l'a choisi pour le compte et réglé un serveur SMTP. C'est moins sûr : qui lit la boîte aux
lettres lit le code. Garder le TOTP pour les administrateurs.

## Exploitation

**Que se passe-t-il si le bastion tombe en panne ?**
Les cibles continuent de fonctionner, mais on ne les administre plus par lui. Prévoir un accès de secours, réservé,
testé et tracé.

**Comment savoir si la clé du coffre gardée hors ligne est la bonne ?**
En la donnant à `test-restauration.sh` avec une sauvegarde : il ouvre tous les secrets sans en afficher un seul. Voir
[sauvegarder](docs/procedures/backup.md#vérifier).

**J'ai perdu la clé du coffre.**
Les mots de passe des cibles, les codes TOTP et les enregistrements sont irrécupérables. Les droits et le journal
restent lisibles. Il faut générer une nouvelle clé, ressaisir les mots de passe et réinitialiser les comptes.

**La mise à jour est-elle automatique ?**
Non, volontairement : une personne la décide toujours, sur le serveur ou, si on l'active, depuis le portail. En cas d'échec, l'ancienne version revient seule. Voir
[mettre à jour](docs/procedures/upgrade.md).

**Le serveur se connecte-t-il à GitHub ?**
Pas par défaut : la version arrive par SSH, et sa signature est vérifiée sur place. La mise à jour depuis le portail,
facultative, ajoute une recherche quotidienne, sans jeton et sous un compte sans privilège.

**Peut-on installer deux bastions en haute disponibilité ?**
Pas aujourd'hui : la base SQLite vit sur un seul serveur.

**Un bastion et Docker ?**
Aucune image n'est fournie. L'isolation repose sur systemd, qui remet à chaque service son seul secret.

## Problèmes connus

Les limites de sécurité sont dans le [modèle de sécurité](docs/architecture/security.md#6-limites-connues), les pannes courantes dans le
[dépannage](docs/procedures/troubleshooting.md). Autres points :

- Un nouveau certificat du portail n'est pris en compte qu'après un redémarrage du portail.
- Une clé FIDO2 ne fonctionne pas si le bastion est joint par une adresse IP.
- Les règles de pare-feu fournies sont en IPv4.
