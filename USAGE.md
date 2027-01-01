# Utiliser Vigilium

Guide pour les techniciens, les administrateurs et les auditeurs. Chacun ne voit dans le menu que ce que ses
[rôles](docs/administration/users-and-roles.md) lui permettent. L'interface dit « équipement » ; les guides disent aussi « cible ».

## Première connexion

1. Ouvrir l'adresse du bastion et saisir l'identifiant et le mot de passe provisoire reçus.
2. Scanner le code affiché avec une application TOTP, puis saisir le code à 6 chiffres. Si le compte est réglé sur
   l'e-mail : *Envoyer le code*, puis saisir celui reçu, valable 10 minutes.
3. Choisir un mot de passe d'au moins 14 caractères. Une phrase convient.

Ensuite, chaque connexion demande le mot de passe puis un code. Si le compte accepte les deux, *Recevoir un code par
e-mail à la place* remplace l'application TOTP. **Mes clés**, en cliquant sur son nom en bas du menu, permet d'ajouter une clé de sécurité
FIDO2 à utiliser à la place du code ; le code reste le secours. La session se ferme après 10 minutes d'inactivité.

## Ouvrir une cible

![Page « Mes accès » : une carte par équipement autorisé](docs/images/screenshots/mes-acces.png)

**Mes accès** montre une carte par équipement autorisé : disponibilité, plage horaire, fonctions permises, motif ou code demandé.
L'étoile place un équipement en tête et dans le filtre *Favoris*. Les autres filtres portent sur le groupe et le type (SSH, VNC, Web).
*Conditions appliquées* résume les règles qui valent pour ces accès.

*Se connecter* ouvre un nouvel onglet :

| Type | Ce qui s'ouvre |
| --- | --- |
| Poste (VNC) | L'écran du poste |
| Serveur (SSH) | Un terminal |
| Équipement (Web) | La page de l'équipement, où l'on saisit ses propres identifiants |

Selon l'autorisation, un motif ou un nouveau code est demandé. Le motif est inscrit au journal : écrire une raison
utile, par exemple un numéro de ticket.

### Pendant une session VNC

La barre propose, selon les droits : Ctrl+Alt+Suppr, presse-papiers, qualité d'image, choix de l'écran, chat, fichiers,
blocage du poste, plein écran. **Terminer** ferme la session.

Le presse-papiers passe par une zone de texte : y coller un texte puis *Envoyer au poste*. Ne pas y laisser un mot
de passe.

### Transférer des fichiers

En VNC sur un poste UltraVNC, et en SSH, le bouton *Fichiers* apparaît si l'autorisation permet d'envoyer ou de récupérer.
Il ouvre deux listes : cet ordinateur à gauche, la cible à droite.

1. *Choisir un dossier* sur cet ordinateur. Le navigateur demande la permission. S'il n'offre pas cette fonction, choisir des
   fichiers ou un dossier à envoyer.
2. À droite, ouvrir le dossier de destination. On ne sort pas du dossier autorisé par l'administrateur.
3. Cocher des fichiers ou des dossiers, puis *Envoyer vers l'équipement* ou *Récupérer sur cet ordinateur*.

Si un fichier existe déjà, l'explorateur demande de le garder ou de le remplacer. *Annuler* arrête l'opération en cours ; les
fichiers déjà passés restent. L'original n'est jamais supprimé. Chaque transfert est inscrit au journal, et l'explorateur se
ferme avec la session.

### Accès en lecture seule

Sans le droit « Clavier et souris », on regarde sans agir : aucune frappe ne part vers un poste ou un serveur, et une
console web n'accepte que les consultations. Une page de connexion par formulaire n'y fonctionne donc pas.

### Fin d'une session

Elle se ferme d'elle-même à la durée maximale, après inactivité, à la fin de la plage horaire, ou si un
administrateur la coupe ou modifie les droits.

### Consoles web ouvertes

Cinq consoles web au plus par personne. **Mes accès** liste celles qui sont ouvertes, avec un bouton pour les fermer : fermer
l'onglet ne suffit pas, la console reste comptée jusqu'à sa coupure pour inactivité.

## Accès hors plage horaire

Si l'autorisation le permet, *Déblocage exceptionnel* apparaît sur les équipements hors plage. Saisir un motif et un
**nouveau** code (TOTP, ou e-mail si l'administrateur l'a permis) : l'accès s'ouvre pour 60 minutes. La session est enregistrée et le déblocage est inscrit au
journal, au nom de la personne.

La cible affiche alors *Débloqué jusqu'au…* et s'ouvre normalement. Le déblocage vaut pour cette cible seulement.
Une console web n'est pas filmée : chaque page et chaque action sont inscrites au journal.

## Administrer

### Déclarer une cible

1. **Équipements et groupes**, *Nouvel équipement* : type, nom, adresse, port.
2. Identifiants de la cible :
   - **SSH** : identifiant et mot de passe ;
   - **VNC** : compte Windows (MS-Logon) ou mot de passe VNC ;
   - **Web** : aucun, l'utilisateur se connecte lui-même.
3. Si la cible est déclarée par un nom DNS, indiquer son réseau autorisé, le plus étroit possible.
4. L'ajouter à un groupe d'équipements. Sans groupe ni autorisation, il n'est ouvert à personne.

Le mot de passe peut aussi rester dans TeamPass : [comment relier un équipement](docs/administration/maintenance.md#mots-de-passe-tenus-par-teampass).

Utiliser sur la cible un compte réservé au bastion, avec les seuls droits utiles. Pour changer son mot de passe :
[maintenance](docs/administration/maintenance.md#mot-de-passe-dune-cible).

**Console web en HTTPS** : ouvrir la fiche, *Inspecter le certificat*, comparer l'empreinte affichée avec celle lue
sur l'équipement lui-même, puis *Épingler cette empreinte*. Sans cela, l'accès reste refusé.

**Chiffrer un poste VNC (VeNCrypt)** : sur un serveur VNC qui propose VeNCrypt (TigerVNC, x11vnc), cocher
*Chiffrer le flux vers la cible (VeNCrypt)* sur la fiche, puis *Inspecter le certificat*, comparer l'empreinte avec
celle du poste et *Épingler cette empreinte*. Sans empreinte épinglée, l'accès chiffré reste refusé. Un poste
UltraVNC classique ne propose pas VeNCrypt : laisser l'option décochée, le flux vers le poste reste en clair (le
trafic entre le navigateur et le bastion est, lui, toujours chiffré en HTTPS).

**Serveur SSH** : ouvrir la fiche, *Inspecter la clé*, comparer l'empreinte avec celle lue sur le serveur lui-même, puis valider avec un
motif et un nouveau code. Tant que ce n'est pas fait, la connexion reste possible, avec un avertissement et une ligne au journal.
Après une réinstallation du serveur, la connexion est refusée jusqu'au remplacement de la clé, au même endroit.

### Donner un accès

![Fiche d'une autorisation](docs/images/screenshots/autorisation.png)

1. Placer les personnes dans un groupe d'utilisateurs, les équipements dans un groupe d'équipements : cliquer sur le groupe,
   cocher, puis *Ajouter au groupe*. Le bouton *Retirer* de la même page enlève un élément du groupe sans le supprimer.
2. Choisir ou créer une **plage horaire**.
3. **Autorisations**, *Nouvelle autorisation* : relier les deux groupes, cocher les fonctions et les conditions.
4. Relire la phrase en haut de la fiche : elle résume l'accès donné.

Réglage prudent pour commencer : motif obligatoire, enregistrement, heures ouvrées, 120 minutes, et seulement les
fonctions nécessaires. Le détail de chaque réglage est dans
[utilisateurs et rôles](docs/administration/users-and-roles.md#autorisations).

### Envoyer les codes par e-mail

Facultatif. **Réglages SMTP**, réservé à l'administrateur complet, déclare le serveur d'envoi
([réglages](CONFIGURATION.md#envoi-des-e-mails-smtp)). Choisir ensuite le facteur de chaque compte sur sa fiche :
[deuxième facteur](docs/administration/users-and-roles.md#deuxième-facteur-dun-compte).
*Tester l'envoi* écrit à l'adresse de votre propre compte et affiche la cause d'un échec.

### Suivre et couper une session

![Page « Sessions »](docs/images/screenshots/sessions.png)

Le **tableau de bord** et la page **Sessions** montrent les sessions VNC, SSH et les consoles web. **Sessions** se filtre
par état, type et texte.
*Couper* demande une confirmation, puis ferme la session en quelques secondes : la personne n'est pas prévenue et un travail non enregistré
peut être perdu. *Geler* protège un enregistrement de la suppression automatique.

Le numéro d'une session ouvre sa **fiche** : personne, équipement, motif, autorisation, durée, enregistrement, et une chronologie tirée du
journal pour qui peut le lire ou relire les enregistrements.

![Fiche d'une session](docs/images/screenshots/fiche-session.png)

Une console web n'est pas filmée. *Relevé* montre chaque page demandée et chaque action envoyée, d'après le journal,
aux mêmes rôles que la relecture des enregistrements.

### Superviser

**Centre d'alertes** réunit les échecs de connexion répétés, les accès refusés, les déblocages et les défauts du bastion. La cloche en haut
de page en donne le nombre sur 24 heures. *Vu* retire une alerte du compteur pour tout le monde, sans rien effacer. Rien n'est envoyé par
e-mail : il faut ouvrir la page ([détail](docs/administration/monitoring.md#centre-dalertes)).

![Centre d'alertes](docs/images/screenshots/alertes.png)

**Santé du bastion** montre l'état du portail, de la passerelle, de la base, des services et de l'heure, la version, les correctifs Ubuntu en attente, l'espace disque et les
certificats qui expirent dans les 30 jours.

La **recherche** en haut de page trouve un équipement, un utilisateur ou une session, dans la limite des droits de chacun.

**Mise à jour**, réservée à l'administrateur complet, annonce la dernière version publiée et liste les
[vérifications du bastion](docs/administration/monitoring.md#vérifications-automatiques) : heure, services,
sauvegarde, dépendances, certificat. Chaque défaut est suivi de ce qu'il faut faire.

## Contrôler et auditer

![Page « Journal d'audit »](docs/images/screenshots/journal.png)

- **Journal d'audit** : recherche par personne, équipement ou événement, filtres par période et par famille. Cliquer sur un événement montre
  la ligne entière. En haut, l'état de la chaîne : « Chaîne intacte », et *Vérifier maintenant*.
- *Exporter en CSV* : reprend les filtres choisis. L'export est inscrit au journal avec l'empreinte du fichier, qui permet de
  [contrôler une copie](docs/administration/logs.md#chercher-et-exporter).
- **Sessions**, *Relire* : relecture d'une session enregistrée, en lecture seule. La relecture est elle-même
  inscrite au journal.
- **Rapport de conformité** : sur une période (30 jours, 3 mois, 12 mois), un récapitulatif des connexions, des
  codes d'authentification par e-mail, des sessions ouvertes, des accès refusés et des déblocages, ventilé par
  personne. *Exporter en CSV* inscrit l'empreinte du fichier au journal, comme l'export du journal.
- **Revue des habilitations** : la liste des autorisations en cours, avec la date de la dernière revue. Au-delà
  d'un trimestre, la page signale qu'elle est à refaire. *Marquer les habilitations comme revues* inscrit une
  preuve au journal.

Signification des événements : [journaux](docs/administration/logs.md#principaux-événements).

## En cas de problème

| Situation | Que faire |
| --- | --- |
| Mot de passe ou téléphone perdu | Demander une réinitialisation à un administrateur |
| Message de refus ou écran noir | [Dépannage](docs/procedures/troubleshooting.md) |
| Connexion ou session que l'on n'a pas faite | Prévenir tout de suite un responsable de la sécurité |
