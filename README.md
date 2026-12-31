<div align="center">

<img src="internal/portal/ui/static/logo.svg" width="88" alt="">

# Vigilium

**Un seul point d'entrée pour administrer les équipements sensibles. Contrôlé, enregistré, vérifiable.**

[![Contrôles](https://github.com/vigilium-project/vigilium/actions/workflows/controles.yml/badge.svg?branch=main)](https://github.com/vigilium-project/vigilium/actions/workflows/controles.yml)
![Go 1.27](https://img.shields.io/badge/Go-1.27-0b6e78)
[![Licence AGPL-3.0](https://img.shields.io/badge/licence-AGPL--3.0-0b6e78)](LICENSE)
![Statut : en développement](https://img.shields.io/badge/statut-en_d%C3%A9veloppement-d99a2b)

[Fonctionnalités](#fonctionnalités) · [Captures](#en-images) · [Architecture](#architecture) · [Installer](INSTALLATION.md) · [Documentation](#documentation) · [Sécurité](SECURITY.md)

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/screenshots/tableau-de-bord-sombre.png">
  <img src="docs/images/screenshots/tableau-de-bord.png" alt="Tableau de bord : sessions en cours, alertes, activité récente et santé du bastion">
</picture>

Vigilium est un bastion d'administration. Les techniciens ouvrent un poste, un serveur ou une console
matérielle **depuis leur navigateur**, sans jamais recevoir le mot de passe de la cible. L'administrateur
décide qui accède à quoi et quand, voit les sessions en cours et peut les couper. Un auditeur les relit.

> [!IMPORTANT]
> Projet en développement, fourni sans garantie. **Aucun audit externe indépendant n'a été réalisé.**
> [Contrôles de sécurité internes](docs/testing.md#contrôles-de-sécurité) réalisés. Version 0.x : à valider dans votre
> environnement avant la production. Lire aussi les [limites connues](docs/architecture/security.md#6-limites-connues).

## Fonctionnalités

| | |
| --- | --- |
| **Accès sans client** | Postes en VNC, serveurs en SSH, consoles d'administration web, dans le navigateur |
| **Droits précis** | Par groupe d'utilisateurs et de cibles : lecture seule ou contrôle, presse-papiers, plage horaire, durée, motif obligatoire |
| **Déblocage exceptionnel** | Hors plage horaire, sur nouveau code et motif : 60 minutes, enregistrées en VNC et SSH, relevées requête par requête en web |
| **Secrets protégés** | Mots de passe des cibles chiffrés, jamais affichés ni transmis au navigateur |
| **Double authentification** | À chaque connexion : code TOTP ou code reçu par e-mail, selon le compte ; clé FIDO2 possible en plus du TOTP. Code redemandé avant une session si l'autorisation l'exige |
| **Annuaire d'entreprise** | Connexion par Active Directory ou LDAP, uniquement en LDAPS |
| **Sessions enregistrées** | VNC et SSH : enregistrement chiffré et relecture. Les frappes au clavier ne sont pas conservées |
| **Coupure en quelques secondes** | Un administrateur ferme une session VNC, SSH ou une console web en cours ; un droit retiré coupe tout accès |
| **Journal vérifiable** | Chaque ligne est liée à la précédente : une modification se voit. Envoi possible vers un collecteur distant |
| **Rôles séparés** | Les cumuls dangereux sont refusés, par exemple ouvrir des sessions et relire les enregistrements. Seul l'administrateur complet y échappe, et ses connexions sont signalées |
| **Bastion qui se contrôle** | Heure, services, dépendances, sauvegarde, pare-feu et certificat vérifiés toutes les 15 minutes, avec quoi faire pour chaque défaut |
| **Mises à jour sûres** | Versions signées, contrôlées par le serveur, avec sauvegarde et retour arrière automatique |

**Transfert de fichiers** pendant une session, en SSH (SFTP) et sur les postes UltraVNC : fichiers et dossiers, dans le seul
dossier autorisé de la cible, avec une taille maximale et une trace au journal. L'envoi et la récupération sont deux droits
séparés, donnés autorisation par autorisation.

Sur les postes UltraVNC s'ajoutent, droit par droit : choix de l'écran, chat et blocage du clavier local.

## En images

**Le technicien** trouve ses cibles, dit pourquoi il se connecte, et travaille dans son navigateur.

| Mes accès | Un poste, en VNC |
| --- | --- |
| ![Cartes des équipements autorisés](docs/images/screenshots/mes-acces.png) | ![Écran d'un poste distant](docs/images/screenshots/session-vnc.png) |
| **Un serveur, en SSH** | **Une carte d'administration, en web** |
| ![Terminal d'un serveur](docs/images/screenshots/session-ssh.png) | ![Console web d'un équipement](docs/images/screenshots/console-web.png) |

**L'administrateur** décide, surveille et relit.

| Une autorisation | Sessions, avec relecture |
| --- | --- |
| ![Réglage d'une autorisation](docs/images/screenshots/autorisation.png) | ![Liste des sessions](docs/images/screenshots/sessions.png) |
| **Fiche d'une session, avec sa chronologie** | **Centre d'alertes** |
| ![Fiche d'une session](docs/images/screenshots/fiche-session.png) | ![Centre d'alertes](docs/images/screenshots/alertes.png) |
| **Journal d'audit** | **État du bastion et mises à jour** |
| ![Journal d'audit vérifié](docs/images/screenshots/journal.png) | ![Vérifications du bastion](docs/images/screenshots/mise-a-jour.png) |

*Captures de l'application réelle, avec des personnes, des équipements et un état de serveur fictifs.*

## Architecture

![Schéma d'architecture](docs/images/architecture.png)

Un seul binaire, lancé par deux services aux comptes système séparés. Le portail, exposé au réseau, ne
détient **jamais** la clé du coffre : même compromis, il ne peut pas déchiffrer un mot de passe. La passerelle revérifie
chaque accès, puis ouvre elle-même la connexion vers la cible.

Détail : [architecture](ARCHITECTURE.md), [réseau](docs/architecture/network.md),
[modèle de sécurité](docs/architecture/security.md).

## Démarrer

**Essayer sur un poste Linux**, avec un faux poste VNC et des données jetables (prérequis dans
[CONTRIBUTING.md](CONTRIBUTING.md)) :

```bash
bash test/env.sh /tmp/vigilium-essai      # https://localhost:8443, Ctrl+C pour tout arrêter
```

**Installer sur un serveur** Ubuntu : suivre le [guide d'installation](INSTALLATION.md).

## Documentation

| Découvrir | Exploiter | Comprendre et contribuer |
| --- | --- | --- |
| [Utilisation](USAGE.md) | [Installation](INSTALLATION.md) | [Architecture](ARCHITECTURE.md) |
| [Questions fréquentes](FAQ.md) | [Configuration](CONFIGURATION.md) | [Réseau et pare-feu](docs/architecture/network.md) |
| [Journal des versions](CHANGELOG.md) | [Utilisateurs et rôles](docs/administration/users-and-roles.md) | [Modèle de sécurité](docs/architecture/security.md) |
| [Politique de sécurité](SECURITY.md) | [Journaux](docs/administration/logs.md) | [Contribuer](CONTRIBUTING.md) |
| [Compatibilité](docs/compatibility.md) | [Entretien](docs/administration/maintenance.md) | [Tests](docs/testing.md) |
| | [Surveillance](docs/administration/monitoring.md) | [Clés et secrets](docs/security/key-management.md) |
| | | [Publier une version](docs/procedures/release.md), [régler le dépôt](docs/procedures/github.md) |

Procédures : [sauvegarder](docs/procedures/backup.md), [restaurer](docs/procedures/restore.md),
[mettre à jour ou revenir en arrière](docs/procedures/upgrade.md), [dépanner](docs/procedures/troubleshooting.md).

## Licence

Copyright © 2026 les auteurs de Vigilium. Logiciel libre sous licence
[GNU Affero General Public License, version 3](LICENSE) (`AGPL-3.0-only`) : chacun peut l'utiliser, l'étudier,
le modifier et le redistribuer. Qui le distribue, ou propose par le réseau une version qu'il a modifiée, doit
en fournir le code source sous la même licence. Aucune garantie n'est donnée (articles 15 et 16 de la licence).

Les composants tiers gardent leur propre licence, dont [noVNC](internal/portal/ui/static/novnc/LICENSE.txt) (MPL-2.0),
[xterm.js](internal/portal/ui/static/xterm/LICENSE) (MIT), les polices
[Inter](internal/portal/ui/static/fonts/Inter-OFL.txt) et [IBM Plex Mono](internal/portal/ui/static/fonts/OFL.txt) (OFL-1.1), et les
icônes [Lucide](internal/portal/ui/static/icones/LICENSE) (ISC et MIT). Chaque version publiée contient la liste
complète et les textes.
