# Compatibilité

Ce qui est essayé, et comment. **Essayé** veut dire : rejoué par les [contrôles automatiques](testing.md). Le reste peut
fonctionner, sans garantie. Un essai réussi ou raté ailleurs peut être proposé dans un ticket, en donnant le type
d'équipement, jamais une adresse, un nom de serveur ou un numéro de série.

## Serveur

| Élément | État |
| --- | --- |
| Ubuntu Server 24.04 et 26.04 | Pris en charge. Tout autre système est signalé comme jamais essayé |
| Processeur x86-64 (amd64) | Pris en charge : seule architecture publiée |
| Processeur ARM | Non publié, non essayé |
| Mémoire, disque | [Avant de commencer](../INSTALLATION.md#avant-de-commencer) |
| Paquets du système | Versions minimales dans `deploy/dependances`, contrôlées avant chaque mise à jour |
| Compilation | Go, dans la version figée par `go.mod` |

## Navigateur

| Navigateur | État |
| --- | --- |
| Chromium | Essayé : parcours complet à chaque pull request |
| Chrome, Edge | Même moteur que Chromium, non essayés automatiquement |
| Firefox, Safari | Non essayés automatiquement |

Pour les transferts, Chrome et Edge ouvrent un dossier du poste, avec l'accord de la personne. Les autres navigateurs, qui
n'offrent pas cette fonction, envoient des fichiers choisis un à un ou un dossier entier, et ce qu'ils récupèrent arrive dans les
téléchargements, un dossier en ZIP.

Le portail exige TLS 1.3. Une clé FIDO2 demande que le bastion soit joint par un nom, pas par une adresse IP.

## Cibles

| Type | Essayé automatiquement | Non essayé automatiquement |
| --- | --- | --- |
| VNC | TigerVNC, mot de passe VNC | Un vrai poste UltraVNC : MS-Logon, discussion et transfert de fichiers ne sont joués que contre un poste simulé ; le transfert l'est aussi contre x11vnc |
| SSH | Tests du code, avec un serveur SSH de test | Serveurs et équipements réseau réels |
| Web | Serveur web de test, avec connexion par cookie et redirection | Cartes d'administration, commutateurs, pare-feu |

Les clients VNC et SSH d'un poste ne servent pas : la session s'ouvre dans le navigateur.

En SSH, le bastion n'accepte plus d'algorithme fondé sur SHA-1, sauf
[exception par équipement](administration/maintenance.md#anciens-équipements-ssh).

## Coffre de mots de passe

| Logiciel | Essayé automatiquement | Non essayé automatiquement |
| --- | --- | --- |
| TeamPass 3, par son API | Serveur simulé, d'après la documentation officielle | Un vrai TeamPass |

## Transferts de fichiers

| Cible | Il faut | Essayé automatiquement |
| --- | --- | --- |
| Poste VNC | UltraVNC, avec le transfert de fichiers permis dans ses réglages | Poste simulé et x11vnc, jamais un vrai poste UltraVNC |
| Serveur SSH | SFTP. Un équipement réseau n'offre souvent que le terminal : le message le dit | Serveur OpenSSH et serveur de test |

| Limite | Valeur |
| --- | --- |
| Taille d'un fichier | [`BASTION_FT_CAP`](../CONFIGURATION.md), 100 Mio d'origine |
| Dossier récupéré en ZIP | 2 000 fichiers et dossiers, 12 minutes |
| Entrées affichées par dossier | 10 000 |

Ne passent pas : les liens symboliques, les raccourcis de dossier Windows, les fichiers spéciaux, et les noms que Windows refuse
quand la cible est un poste.

## Ce qui ne fonctionne pas

| Besoin | État |
| --- | --- |
| RDP | Non pris en charge |
| SSH avec une clé au lieu d'un mot de passe | Non pris en charge |
| Équipement web dont la page crée elle-même son cookie de connexion | La connexion ne tient pas |
| Console web quand le bastion n'a qu'une adresse IP | Impossible : il faut un nom, `console.<nom>` et, pour en ouvrir plusieurs à la fois, `*.console.<nom>` |
| Règles de pare-feu en IPv6 | À ajouter soi-même |

Détail et précautions : [limites connues](architecture/security.md#6-limites-connues).
