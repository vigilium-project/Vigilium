# Réseau et pare-feu

Tous les noms et toutes les adresses de cette page sont des exemples.

## Flux

```mermaid
flowchart LR
    U[Utilisateurs] -->|443 HTTPS| B[Vigilium]
    A[Postes d'administration] -->|22 SSH| B
    B -->|5900 VNC| V[Postes]
    B -->|22 SSH| S[Serveurs]
    B -->|443 HTTPS ou 80 HTTP| W[Consoles web]
    B -->|636 LDAPS| L[Annuaire]
    B -->|587 ou 465 SMTP| M[Messagerie]
    B -->|6514 syslog TLS| J[Collecteur de journaux]
    B -->|53 DNS| I[Serveur DNS]
    B -->|4460 NTS, 123 NTP| T[Serveurs de temps publics]
    B -->|80, 443| D[Dépôts Ubuntu]
```

| Sens | Port | De | Vers | Nécessaire |
| --- | --- | --- | --- | --- |
| Entrée | TCP 443 | Utilisateurs | Portail et console web | Oui |
| Entrée | TCP 22 | Postes d'administration | SSH du serveur | Oui |
| Sortie | TCP 5900 | Passerelle | Cibles VNC | Selon les cibles |
| Sortie | TCP 22 | Passerelle | Cibles SSH | Selon les cibles |
| Sortie | TCP 443, 80 | Passerelle | Consoles web | Selon les cibles |
| Sortie | TCP 636 | Portail | Annuaire, en LDAPS | Si un annuaire est configuré |
| Sortie | TCP 6514 | rsyslog | Collecteur de journaux | Recommandé |
| Sortie | TCP 587 ou 465 | Passerelle | Serveur SMTP, codes et avis par e-mail | Si le 2ᵉ facteur par e-mail est utilisé |
| Sortie | TCP 443 | Passerelle | TeamPass | Si le [coffre TeamPass](../../CONFIGURATION.md#coffre-teampass) est utilisé |
| Sortie | UDP et TCP 53 | Serveur | DNS | Oui |
| Sortie | UDP 123 | Serveur | [Serveurs de temps](../administration/maintenance.md#heure-du-serveur) | Oui |
| Sortie | TCP 4460 | Compte `_chrony` | `1.ntp.ubuntu.com` à `4.ntp.ubuntu.com`, `ntp-bootstrap.ubuntu.com` | Oui, avec les serveurs publics authentifiés (NTS) |
| Sortie | TCP 80, 443 | Compte `_apt` | Dépôts Ubuntu | Pour les correctifs système |
| Sortie | UDP 67 | Serveur | Serveur DHCP | Si l'adresse est donnée par DHCP |
| Sortie | TCP 443 | Compte `bastion-maj` | GitHub (`github.com` et ses serveurs de fichiers) | Pour [mettre à jour](../procedures/upgrade.md) depuis GitHub. Rien ne part sans demande, sauf si la recherche quotidienne est activée |

Le port de chaque cible est réglable sur sa fiche : ouvrir dans le pare-feu ceux que l'on utilise. Le TOTP
repose sur l'heure : régler [l'heure du serveur](../administration/maintenance.md#heure-du-serveur) est indispensable.

Par défaut, Vigilium ne se connecte **jamais** à Internet de lui-même, ni à GitHub. Le système, lui, y prend l'heure
et ses correctifs.

### À l'intérieur du serveur

| De | Vers | Moyen |
| --- | --- | --- |
| Navigateur | Portail | HTTPS, TLS 1.3 au minimum. Les sessions VNC et SSH et la relecture passent en WebSocket dans la même connexion, sans autre port |
| Portail | Passerelle | Socket Unix `/run/bastion/gateway.sock`. C'est leur seul lien, et il n'est pas joignable par le réseau |
| Portail, passerelle | Base SQLite | Fichier local. Aucun port de base de données |

### Flux interdits

| Flux | Ce qui l'empêche |
| --- | --- |
| Utilisateur vers une cible, sans passer par le bastion | **Le réseau, à régler soi-même** ([segmentation](#segmentation-conseillée)). Vigilium ne peut pas l'empêcher |
| Portail vers une cible | La conception : seule la passerelle ouvre les connexions vers les cibles |
| Passerelle vers le serveur lui-même, le multicast ou une adresse de lien local | La passerelle, [dans tous les cas](#limiter-les-adresses-atteintes) |
| Passerelle ou portail vers Internet | **Le [pare-feu](#pare-feu-du-serveur), à régler soi-même.** Les deux services n'en ont aucun besoin |
| Un réseau vers un autre à travers le bastion | Le bastion ne route rien, sauf si le système a été réglé pour |
| Portail en HTTP simple | Le portail n'écoute qu'en HTTPS |

### Selon le type de console

| | VNC | SSH | Web |
| --- | --- | --- | --- |
| Port habituel de la cible | TCP 5900 | TCP 22 | TCP 443, ou 80 en HTTP |
| Protocole vers la cible | RFB | SSH | HTTPS (TLS 1.2 au minimum) ou HTTP |
| Chiffré jusqu'à la cible | Non : réseau isolé nécessaire | Oui | En HTTPS seulement |
| Nom DNS de plus | Non | Non | `console.<nom du bastion>` et `*.console.<nom du bastion>` |
| À ouvrir pour l'utilisateur | TCP 443 vers le bastion | TCP 443 vers le bastion | TCP 443 vers le bastion |
| À prévoir | Le transfert de fichiers UltraVNC utilise le même port de la cible | Contrôler l'empreinte de la première connexion | Épingler le certificat de l'équipement |

## Noms DNS

| Nom | Usage |
| --- | --- |
| `bastion.exemple.lan` | Portail. C'est la valeur de `BASTION_HOST` ; toute requête à un autre nom est refusée |
| `console.bastion.exemple.lan` | Consoles web. Nécessaire seulement si l'on déclare des cibles Web |
| `*.console.bastion.exemple.lan` | Une adresse par équipement (`c1.console.`, `c2.console.`...), pour ouvrir plusieurs consoles à la fois sans rien partager |

Les trois noms pointent vers le même serveur et **doivent figurer dans le certificat TLS**. Un certificat générique
`*.exemple.lan` ne couvre pas `console.bastion.exemple.lan`, qui a un niveau de plus. Le serveur du bastion doit lui aussi
trouver ces noms : sans cela, ou sans certificat, il revient à une seule adresse pour toutes les consoles. La page
**Paramètres** dit ce qui manque. `changer-nom.sh` refait un certificat auto-signé qui couvre les trois.

## Segmentation conseillée

- Placer le bastion dans un réseau d'administration à part.
- N'autoriser l'administration des cibles (5900, 22, 443) **que depuis le bastion**. Sans cette règle, on peut
  le contourner, et ses contrôles ne protègent plus rien.
- Réserver le SSH du serveur aux seuls postes d'administration.

## Pare-feu du serveur

**Vigilium n'installe aucune règle de pare-feu et n'en modifie aucune.** Filtrer ce serveur, sur lui-même ou sur le pare-feu du
réseau, revient à l'administrateur : c'est la première protection à mettre en place. Les flux à ouvrir sont ceux du
[tableau](#flux), et rien d'autre. Un serveur installé avant la v0.10.0 garde ses règles.

[`deploy/bastion.nft`](../../deploy/bastion.nft) est un modèle **facultatif** pour nftables. Il bloque tout par défaut, en entrée
comme en sortie. À adapter avant de le charger :

| Élément | À renseigner |
| --- | --- |
| `USERS` | Réseau des utilisateurs du portail |
| `CIBLES` | Réseau des cibles |
| `VNC_PORT`, `SSH_PORT`, `WEB_PORT` | Ports utilisés par les cibles |
| `admin_ssh` | Adresses des postes d'administration |

Des flux facultatifs y sont en commentaire, à activer au besoin : l'annuaire (636), le collecteur (6514), le
serveur SMTP (587 ou 465) et la recherche de versions sur GitHub (443, compte `bastion-maj` seul). Seuls les comptes
`_apt` et `bastion-maj` peuvent joindre Internet en 80 ou 443, et aucun des deux services du bastion. Installer le paquet
`chrony` avant de charger ces règles, et ne pas le purger ensuite : l'une d'elles nomme son compte, `_chrony`. Sans ce
compte, nftables refuse tout le fichier et le serveur démarre **sans pare-feu**, ce que signale la page **Mise à jour**.
Les règles d'exemple sont en IPv4 : en IPv6, les flux utiles sont à ajouter.

L'en-tête du modèle donne les commandes pour le charger, avec un retour automatique pour ne pas perdre l'accès SSH.

### Ajouter une règle

Sur Ubuntu, les règles chargées au démarrage sont dans `/etc/nftables.conf`. Après l'avoir modifié, par exemple pour retirer le `#` devant le flux
SMTP et y mettre l'adresse du serveur, contrôler puis charger :

```bash
nft -c -f /etc/nftables.conf && nft -f /etc/nftables.conf && echo "RÉUSSI : règles chargées."
```

## Limiter les adresses atteintes

Un contrôle dans la passerelle s'ajoute au pare-feu, et ne le remplace pas. L'adresse d'une cible est résolue une seule fois,
vérifiée, puis utilisée telle quelle : un nom DNS ne peut pas être détourné entre le contrôle et la connexion.

- **SSH et VNC avec identifiant** : l'adresse doit appartenir aux réseaux autorisés de la cible. Pour une cible
  déclarée par son adresse IP, c'est cette adresse seule.
- **Web** : l'adresse doit appartenir à la [plage des équipements](../../CONFIGURATION.md#plage-des-équipements), réglée dans la page
  **Paramètres**. Plage vide : accès refusé.
- **VNC sans authentification** (essais seulement) : pas de réseau à comparer. Seule la règle suivante s'applique.
- **Toujours** : la boucle locale, le multicast et les adresses de lien local sont refusés.
