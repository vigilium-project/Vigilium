# Utilisateurs, rôles et autorisations

Vigilium sépare deux questions :

- **Que peut administrer cette personne ?** Ses **rôles** répondent.
- **Quelles cibles peut-elle ouvrir ?** Les **autorisations** de ses groupes répondent.

Un administrateur des accès ne peut donc pas ouvrir de session s'il n'a pas aussi le rôle Utilisateur et une
autorisation.

## Rôles fournis

V = voir, M = modifier ou exercer.

| Permission | Administrateur des accès | Responsable sécurité | Auditeur | Utilisateur | Administrateur complet |
| --- | :-: | :-: | :-: | :-: | :-: |
| Utilisateurs et groupes | M | V | V | | M |
| Équipements et groupes, identifiants compris | M | V | V | | M |
| Autorisations et plages | M | V | V | | M |
| Sessions (voir, couper, geler) | M | M | | | M |
| Enregistrements (relire) | | V | V | | M |
| Journal d'audit | V | V | V | | M |
| Rôles | | M | V | | M |
| Ouvrir des sessions | | | | M | M |

Pages communes à plusieurs permissions :

| Page ou action | Permission demandée |
| --- | --- |
| Centre d'alertes, export du journal | Journal d'audit, voir. L'état du bastion n'y figure que pour qui voit aussi les sessions ou les enregistrements |
| Marquer une alerte comme vue | Journal d'audit, voir, et Sessions, modifier |
| Santé du bastion, fiche d'une session | Sessions ou Enregistrements, voir |
| Recherche en haut de page | Chaque catégorie suit sa propre permission : équipements, utilisateurs, sessions |

D'autres rôles se créent dans **Rôles**. L'administrateur complet se donne et se retire seulement depuis la
console du serveur.

## Cumuls refusés

- Modifier les **autorisations** et modifier les **rôles**.
- **Ouvrir des sessions** et **relire les enregistrements**.
- Personne ne modifie ses propres rôles.

L'administrateur complet échappe aux deux premières règles. Chacune de ses connexions est signalée au tableau de
bord, au centre d'alertes et au journal. Le bastion prévient aussi quand il n'y a aucun administrateur complet, ou plus de deux.

## Ajouter une personne

1. **Utilisateurs et groupes**, *Nouvel utilisateur*. Le mot de passe provisoire s'affiche une fois et vaut
   24 heures : le transmettre de vive voix.
2. Sur sa fiche, cocher ses groupes. Pour plusieurs personnes à la fois, [ouvrir plutôt le groupe](#voir-et-changer-le-contenu-dun-groupe).
3. Lui attribuer ses rôles. Cela demande la permission **Rôles** : avec les rôles fournis, c'est une autre
   personne que celle qui a créé le compte.
4. Si elle doit recevoir ses codes par e-mail, régler son [deuxième facteur](#deuxième-facteur-dun-compte) maintenant.
5. À sa première connexion, elle inscrit son TOTP, ou saisit le code reçu par e-mail, puis choisit son mot de passe
   (14 caractères au moins).

Pour un compte d'annuaire, choisir la **source d'authentification avant** de donner un rôle d'administration :
ensuite, le portail la verrouille.

## Deuxième facteur d'un compte

Sur la fiche d'un compte, le bloc **Deuxième facteur** fixe l'adresse e-mail et le ou les facteurs : **TOTP
seulement**, **code par e-mail seulement**, ou **les deux au choix** (au moins un ; jamais les deux exigés
ensemble). Avec les deux, la personne présente l'un ou l'autre à chaque fois. La case **autoriser le code
e-mail pour les actions sensibles** (déblocage, rotation, mise à jour, réglages) est à réserver, par prudence,
aux comptes qui n'ont pas le TOTP ; pour un administrateur, préférer le TOTP. Changer l'adresse e-mail prévient
l'ancienne.

L'envoi par e-mail exige un [serveur SMTP](../../CONFIGURATION.md#envoi-des-e-mails-smtp). Un compte
en e-mail seul ne peut pas ouvrir une session VNC/SSH exigeant un code à la connexion ([limites connues](../architecture/security.md#6-limites-connues)).

| Compte à modifier | Qui peut changer ses facteurs |
| --- | --- |
| Utilisateur sans rôle d'administration | Tout compte qui peut modifier les utilisateurs |
| Compte avec un rôle d'administration | Un administrateur complet |
| Administrateur complet | Personne depuis le portail. Lui retirer ce rôle par `full-admin-revoke`, changer ses facteurs, puis `full-admin-grant`. Garder un autre administrateur complet pendant ce temps |
| Son propre compte | Personne : demander à un autre administrateur |

## Retirer une personne

**Désactiver** ferme ses sessions et garde le compte. **Supprimer** est définitif, mais conserve son historique
dans le journal. À chaque départ, désactiver le compte **dans le bastion**, en plus de l'annuaire : un compte
local continue sinon de fonctionner.

## Voir et changer le contenu d'un groupe

Dans **Utilisateurs et groupes** ou **Équipements et groupes**, cliquer sur le nom du groupe. La page montre ce qu'il contient,
avec un bouton *Retirer* par ligne, et la liste de ce qu'on peut y ajouter.

- Un ajout ouvre aussitôt les accès que les autorisations donnent à ce groupe. Un retrait les ferme et coupe les sessions
  en cours concernées ; le compte ou l'équipement n'est pas supprimé.
- Personne ne change ses propres groupes : un autre administrateur doit le faire.
- Chaque ajout et chaque retrait est inscrit au journal.

## Autorisations

Une autorisation relie un **groupe d'utilisateurs** à un **groupe de cibles**, pendant une **plage horaire**.

| Réglage | Effet |
| --- | --- |
| Clavier et souris | Décoché : **lecture seule**, imposée par la passerelle. Rien n'est transmis en VNC ni en SSH ; une console web n'accepte que les consultations |
| Autres fonctions VNC | Ctrl+Alt+Suppr, presse-papiers, choix de l'écran, chat, blocage du poste |
| Envoyer, récupérer des fichiers | Deux droits séparés, en SSH et sur les postes UltraVNC, pendant une session. Seulement dans le dossier autorisé, réglé sur la fiche de la cible |
| Motif obligatoire | L'utilisateur explique pourquoi il se connecte ; le motif est inscrit au journal |
| Redemander le TOTP | Un nouveau code est exigé avant chaque session : TOTP en VNC et SSH ; TOTP, ou e-mail s'il est permis pour le sensible, en web |
| Enregistrer la session | Enregistrement chiffré, relisible par les rôles autorisés. VNC et SSH ; une console web a toujours son relevé |
| Déblocage exceptionnel | Permet d'ouvrir hors plage horaire, pendant 60 minutes, sur nouveau code et motif, une cible à la fois |
| Durée maximale | De 1 à 600 minutes |
| Coupure après inactivité | De 1 à 120 minutes |

Les droits de plusieurs autorisations ne s'additionnent pas : l'utilisateur choisit celle au titre de laquelle
il ouvre la session. Suspendre ou modifier une autorisation coupe les sessions concernées.

### Conditions par groupe de cibles

Dans **Équipements et groupes**, un groupe peut exiger le **motif** ou un **nouveau code** pour toutes ses cibles, par exemple un
groupe « Serveurs critiques ». Ces conditions s'ajoutent à celles des autorisations, et la plus stricte l'emporte :

| L'autorisation exige | Un groupe de la cible exige | Résultat |
| --- | --- | --- |
| Non | Non | Non exigé |
| Oui | Non | Exigé |
| Non | Oui, même si ce n'est pas le groupe de l'autorisation | Exigé |

Les régler demande le droit de modifier les **autorisations**, en plus de celui sur les cibles. Il est aussi exigé pour sortir
une cible d'un groupe qui porte des conditions, ou pour supprimer ce groupe.

> [!NOTE]
> Une **console web** n'est pas filmée : son relevé dit quelles pages et quelles actions ont été demandées, pas ce qui
> était à l'écran. À peser avant de cocher le déblocage exceptionnel pour un équipement sensible.

## Commandes de la console

À lancer en root sur le serveur, avec `/opt/bastion/bastion`. Chacune est inscrite au journal avec le nom de la
personne qui a utilisé `sudo`.

| Commande | Effet |
| --- | --- |
| `user-add LOGIN "NOM"` | Crée un compte |
| `user-reset LOGIN` | Nouveau mot de passe provisoire, TOTP à refaire |
| `user-unlock LOGIN` | Lève le blocage après trop d'essais |
| `user-disable LOGIN`, `user-enable LOGIN` | Désactive, réactive |
| `full-admin-grant LOGIN`, `full-admin-revoke LOGIN` | Donne, retire l'administrateur complet |

## Revue des droits

Tous les trimestres par exemple : comptes inutilisés, administrateurs complets, autorisations sans motif ni
enregistrement, autorisations avec déblocage exceptionnel ou transfert de fichiers. Garder une trace datée de la revue.
