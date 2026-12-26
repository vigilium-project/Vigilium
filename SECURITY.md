# Politique de sécurité

> [!IMPORTANT]
> Vigilium est en développement et fourni sans garantie. **Aucun audit de sécurité externe n'a encore été
> réalisé** : il est recommandé avant un usage en production.

## Versions maintenues

| Version | Correctifs de sécurité |
| --- | --- |
| Dernière version publiée | Oui |
| Versions précédentes | Non : mettre à jour |

## Signaler une faille

**Ne jamais décrire une faille dans un ticket, une discussion ou une pull request.**

1. Ouvrir l'onglet **Security** du dépôt, puis **Report a vulnerability**. Le signalement n'est visible que des
   mainteneurs.
2. Si ce bouton n'est pas proposé, ouvrir un ticket qui demande seulement un contact privé, sans aucun détail.

Indiquer :

- la version (`/opt/bastion/bastion version`) et la partie touchée ;
- les étapes pour reproduire, sur une installation d'essai ;
- ce qu'obtient un attaquant, et avec quels droits de départ.

Ne joindre ni secret, ni base, ni enregistrement, ni adresse interne réelle.

### Traitement

Le projet est tenu sur du temps personnel. Ces délais sont des objectifs, pas un engagement :

| Étape | Objectif |
| --- | --- |
| Accusé de réception | 7 jours |
| Première analyse et gravité | 14 jours |
| Correctif d'une faille grave | Le plus tôt possible, avant toute autre évolution |
| Publication des détails | Après la version corrigée, en accord avec la personne qui a signalé |

La personne qui signale est citée dans le [journal des versions](CHANGELOG.md), sauf si elle préfère rester
anonyme.

Tester sur sa propre installation est bienvenu. Ne jamais tester l'installation d'un tiers sans son accord.

## Bonnes pratiques de déploiement

1. **Isoler** le bastion dans un réseau d'administration, sur un serveur qui ne fait rien d'autre.
2. **Fermer les accès directs** aux cibles : leurs ports d'administration ne répondent qu'au bastion.
3. **Garder la clé du coffre hors ligne**, séparée des sauvegardes.
4. **Envoyer le journal** vers un autre serveur, avec d'autres administrateurs.
5. **Séparer les rôles**, deux administrateurs complets au plus, une revue des droits par trimestre.
6. **Donner au bastion des comptes réservés** sur les cibles, avec les seuls droits utiles.
7. **Appliquer** les correctifs Ubuntu et les nouvelles versions, **sauvegarder** chaque jour, **essayer** la
   restauration.

La mise en œuvre est décrite dans [INSTALLATION.md](INSTALLATION.md) et
[réseau et pare-feu](docs/architecture/network.md).

## Limites connues

Faits établis à la lecture du code, à prendre en compte avant de déployer.

| Limite | Conséquence | En attendant |
| --- | --- | --- |
| **Consoles web** : l'écran n'est pas filmé, même en déblocage exceptionnel. Le journal garde un relevé des requêtes | On sait quelles pages et quelles actions ont été demandées, pas ce qui a été vu ou saisi | Se fier aussi au journal de l'équipement ; compte nominatif sur chaque équipement |
| **Consoles web** : une page qui se rafraîchit seule compte comme une activité | La coupure après inactivité peut ne pas jouer | Durée maximale courte |
| **Consoles web en lecture seule** : le tri se fait sur la méthode HTTP (GET et HEAD passent, le reste est refusé) | Une consultation GET qui modifie l'équipement reste possible sur un matériel qui s'y prête | Réserver la lecture seule à des équipements dont les GET ne changent rien ; sinon accorder « Clavier et souris » et s'en remettre au journal |
| **Consoles web ouvertes en même temps** : toutes partagent l'adresse `console.<nom du bastion>` | Une page d'équipement restée ouverte peut agir sur la console ouverte ensuite dans le même navigateur, avec la connexion en cours. Elle n'atteint jamais le portail | Une console à la fois ; fermer l'onglet d'un équipement avant d'en ouvrir un autre |
| **Consoles web** : seuls les cookies posés par le serveur de l'équipement lui sont rendus | Un équipement dont la page crée elle-même son cookie de connexion ne garde pas la connexion | Administrer cet équipement autrement |
| **VNC** : l'image et les frappes ne sont pas chiffrées entre le bastion et le poste, et l'identité du poste n'est pas vérifiée | Lecture ou usurpation possible par qui contrôle ce réseau | Réseau d'administration isolé |
| **Web en HTTP** : même situation | Mot de passe de l'équipement lisible sur ce réseau | Préférer HTTPS |
| **SSH** : la première clé d'hôte vue est acceptée | Interception possible lors de la toute première connexion | Comparer l'empreinte inscrite au journal avec celle du serveur |
| **SSH** : identification par mot de passe seulement | Pas de clé SSH vers les cibles | Mot de passe long, propre à chaque cible |
| Mots de passe des cibles : pas de changement périodique automatique ; à la demande pour SSH seulement, option désactivée par défaut | Rotation dépendante d'une procédure | Calendrier de changement |
| **Rotation SSH** : le compte doit être root ou pouvoir lancer `chpasswd` par `sudo` | Qui a ce droit peut changer tout mot de passe de la cible, root compris | Ne l'accorder que si ce compte administre déjà la machine ; sinon, changer le mot de passe à la main |
| **Deuxième facteur par e-mail** : un compte en e-mail seul s'authentifie par mot de passe et code reçu par e-mail | Une boîte e-mail compromise, avec le mot de passe, suffit à ouvrir une session : l'e-mail n'est pas un second facteur aussi fort que le TOTP | Réserver le TOTP, ou les deux facteurs, aux comptes d'administration ; soigner la sécurité de la messagerie |
| **Second facteur par e-mail** : les écrans VNC et SSH exigeant un code à la connexion, et la validation d'un transfert de fichiers, restent au TOTP | Un compte en e-mail seul ne peut pas satisfaire ce MFA de connexion | Donner le TOTP (ou les deux facteurs) aux comptes qui ouvrent des sessions VNC/SSH exigeant un MFA |
| Un attaquant **root** sur le serveur contrôle tout | Journal local falsifiable, secrets lisibles | Durcissement, collecteur distant |
| Un seul serveur, sans bascule automatique | Panne du bastion : plus d'accès par lui | Accès de secours hors bastion, contrôlé et tracé |

## Ce que fait le projet

- Contrôles sur chaque pull request : tests, failles connues des dépendances, recherche de secrets dans tout
  l'historique. Les failles connues sont recherchées de nouveau chaque semaine.
- Dépendances et actions GitHub épinglées, mises à jour par pull request relue.
- Versions reproductibles, signées hors de GitHub, vérifiées par le serveur avant toute extraction.
- [Règles de conception](docs/architecture/security.md#2-règles-de-sécurité-à-ne-jamais-casser) que toute
  modification doit respecter.
