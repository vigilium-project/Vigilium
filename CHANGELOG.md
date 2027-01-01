# Journal des versions

Tous les changements visibles de Vigilium. La forme s'inspire de
[Keep a Changelog](https://keepachangelog.com/fr/1.1.0/). Les numéros suivent `vMAJEUR.MINEUR.CORRECTIF`.
`v1.0.0` est réservée à la première version passée par un test d'intrusion externe.

Rubriques : **Ajouté**, **Modifié**, **Corrigé**, **Retiré**, **Sécurité**, et **Mise à niveau** pour ce que
l'administrateur doit faire.

## v0.18.0 (2027-01-01)

**Conformité NIS2.** Un rapport de conformité exportable et une revue trimestrielle des habilitations. Aucun
audit externe n'a eu lieu.

Première version publiée depuis la v0.12.0. Elle contient aussi les versions v0.13.0 à v0.17.0, jamais publiées
séparément : lire leurs sections plus bas dans `CHANGELOG.md`, **y compris leurs rubriques « Mise à niveau »**.

### Ajouté

- **Rapport de conformité** (menu *Rapport de conformité*, droit *journal d'audit*). Sur une période choisie
  (30 jours, 3 mois par défaut, 12 mois) : récapitulatif des connexions au portail, des codes d'authentification
  par e-mail, des sessions ouvertes, des accès refusés et des déblocages exceptionnels, avec une ventilation par
  personne. Exportable en CSV, dont l'empreinte SHA-256 est inscrite au journal comme pour l'export du journal.
- **Revue des habilitations** (menu *Revue des habilitations*, droit *autorisations*). La page liste les
  autorisations en cours et signale quand la dernière revue remonte à plus d'un trimestre. Marquer la revue
  inscrit une preuve au journal d'audit, protégée par la chaîne de hachage.
- **Fiche d'un groupe**, pour les personnes et pour les équipements. Un clic sur le groupe montre ce qu'il contient, permet
  d'y ajouter plusieurs éléments existants d'un coup et d'en retirer un. Il fallait jusqu'ici passer par chaque fiche.

### Modifié

- **Le portail occupe toute la largeur de l'écran.** Le contenu s'arrêtait à 1 500 pixels. Les textes longs et les champs
  gardent une longueur lisible. Menu, pages et fonctions sont inchangés.
- **Thème clair pour tout le monde**, pensé pour un usage prolongé : ni blanc pur ni noir pur, couleurs moins vives, textes à
  4,5 de contraste au moins (WCAG AA), contrôlés par un test. Le portail ne suit plus le réglage sombre du système. Les
  écrans de session VNC et SSH gardent leur fond sombre.

### Sécurité

- Les deux vues ne lisent que le journal d'audit et les autorisations ; elles ne modifient aucun accès ni aucun
  secret. Le rapport ne compte que des événements réels du journal : la ventilation est par personne, car le
  journal d'audit ne comporte pas de colonne « équipement ».
- La fiche d'un groupe suit les règles déjà en place : droit de modifier les utilisateurs ou les équipements, personne ne
  change ses propres groupes, et sortir un équipement d'un groupe qui porte des conditions demande le droit de modifier les
  autorisations. Chaque ajout et chaque retrait est inscrit au journal (`groupe.ajout`, `groupe.retrait`,
  `groupe_cibles.ajout`, `groupe_cibles.retrait`).

## v0.17.0 (non publiée, incluse dans v0.18.0)

**Amélioration de sécurité.** Chiffrement optionnel du flux VNC entre le bastion et le poste. Aucun audit externe
n'a eu lieu.

### Ajouté

- **Chiffrement du flux VNC par VeNCrypt + TLS**, à activer par cible (case *Chiffrer le flux vers la cible
  (VeNCrypt)* sur la fiche). La cible est authentifiée par son certificat X.509, inspecté puis épinglé depuis la
  fiche comme pour les consoles web (*Inspecter le certificat*, comparer l'empreinte, *Épingler cette empreinte*).

### Sécurité

- Seuls les sous-types VeNCrypt **X509** sont acceptés (le serveur présente un vrai certificat à épingler). Les
  modes TLS anonymes et sans chiffrement sont refusés. Tant qu'aucun certificat n'est épinglé, l'accès chiffré est
  refusé (refus par défaut, échec fermé). L'inspection passe par l'anti-SSRF, bornée aux réseaux du compte de la
  cible, et ne fait transiter aucune donnée.

### Mise à niveau

- Migration additive appliquée au démarrage (schéma 27, colonne `machines.vnc_chiffre`). L'option est **décochée par
  défaut** : sans action, le comportement VNC est inchangé (en clair). Le chiffrement n'aide que les serveurs VNC qui
  proposent VeNCrypt (TigerVNC, x11vnc) ; un poste UltraVNC classique reste en clair. Le trafic entre le navigateur
  et le bastion reste, lui, toujours chiffré en HTTPS.

## v0.16.0 (non publiée, incluse dans v0.18.0)

**Amélioration de sécurité.** Rotation de la clé du coffre. Aucun audit externe n'a eu lieu.

### Ajouté

- **Rotation de la clé du coffre** (`bastion vault-rotate FICHIER_CLE`), à lancer passerelle arrêtée : tous
  les secrets scellés (mots de passe des comptes, codes TOTP, mot de passe SMTP, liens TeamPass, plage des
  équipements, validations de clés SSH) sont rescellés sous une clé neuve, même contenu. La commande refuse
  d'agir si l'ancienne clé n'ouvre pas tout, prend d'abord une sauvegarde (lisible avec l'ancienne clé), écrit
  la clé neuve dans un fichier à part, puis rescelle dans une transaction (un échec laisse la base intacte).
  Les repères sont réinitialisés comme après une restauration. **Fonction critique : tester la restauration
  depuis une sauvegarde avant de s'y fier ; garder l'ancienne clé pour les anciennes sauvegardes.**

### Mise à niveau

- Aucune action requise. La rotation est un outil à lancer à la demande, jamais automatiquement.

## v0.15.0 (non publiée, incluse dans v0.18.0)

**Amélioration de sécurité.** Envoi du journal d'audit vers un collecteur distant, analyse statique gosec, et
documentation précisée de l'anti-SSRF des postes VNC sans mot de passe. La base passe à la version 26. Aucun
audit externe n'a eu lieu.

### Ajouté

- **Envoi du journal vers un collecteur syslog distant**, optionnel et désactivé au départ : TCP chiffré par
  TLS (RFC 5424), certificat du collecteur épinglé en option, reprise sans trou ni doublon après une coupure,
  bouton **Tester l'envoi**. Réglé dans la page **Paramètres**, section **Journal distant**
  ([journaux](docs/administration/logs.md#envoyer-le-journal-vers-un-collecteur)). Le journal local chaîné
  reste la référence ; la passerelle ne fait que recopier les lignes déjà inscrites.

### Sécurité

- Analyse statique **gosec** (conversions d'entiers, règle G115) ajoutée aux contrôles GitHub. Les conversions
  existantes, toutes portant sur des longueurs ou tailles bornées, sont annotées après vérification.
- **Adresse du collecteur syslog bornée.** L'envoi vers le collecteur résout le nom puis se connecte à
  l'adresse vérifiée, comme pour une cible : boucle locale, lien-local, multicast et adresses non routables
  sont refusés ; un collecteur distant ou interne légitime reste joignable. Défense en profondeur contre un
  repointage de l'envoi vers une adresse interne.

### Modifié

- Documentation précisée : un poste VNC sans mot de passe est borné par la plage des équipements réglée dans
  l'interface, sinon par les seuls blocages permanents (boucle locale, adresses non « global unicast »).
  `BASTION_RESEAUX` ne confine pas un poste sans mot de passe. Comportement inchangé.

## v0.14.0 (non publiée, incluse dans v0.18.0)

**Correctif de sécurité.** Relecture complète du code, corrections et contrôles plus stricts, coffre TeamPass facultatif, durcissement du
serveur et veille quotidienne. La base passe à la version 25. Aucun audit externe n'a eu lieu.

### Ajouté

- **Coffre TeamPass**, facultatif : le mot de passe d'un équipement peut rester dans une fiche TeamPass 3, lue à chaque connexion et
  jamais gardée. TeamPass en panne, l'accès est refusé. Essayé contre un serveur simulé seulement
  ([réglages](CONFIGURATION.md#coffre-teampass)).
- **Échange de clés affiché** sur la fiche de chaque équipement, à l'essai SMTP et page **Mise à jour** : hybride post-quantique ou
  classique. Une alerte prévient s'il s'affaiblit.
- `durcir-serveur.sh`, facultatif et réversible : SSH par clé, correctifs Ubuntu automatiques, réglages du noyau
  ([guide](docs/administration/maintenance.md#durcir-le-serveur)).
- Vérifications du serveur : SSH ouvert aux mots de passe, correctifs automatiques coupés, réglage qui affaiblit TLS.
- Veille quotidienne des failles connues, sur le code et sur la version publiée.

### Modifié

- **SSH vers les équipements : plus aucun algorithme SHA-1.** Exception possible, équipement par équipement.
- La plage des équipements vaut pour **toutes** les consoles web, avec ou sans compte, et pour les postes VNC sans mot de passe.
- Un équipement qui change d'adresse hors de son réseau autorisé, ou un serveur SMTP modifié : le mot de passe est à ressaisir.
- Le type d'un équipement qui a des identifiants enregistrés ne se change plus.
- Changer les facteurs ou l'annuaire d'un compte le déconnecte. Personne ne change ses propres groupes.
- Nouvelles installations : certificat auto-signé en P-384.

### Corrigé

- Le droit *Identifiants des équipements* n'est plus perdu quand on enregistre un rôle.
- Les essais de connexion faits ailleurs ne bloquent plus une personne qui se connecte depuis une adresse déjà connue.
- Un transfert SFTP interrompu pendant un remplacement ne perd plus le fichier d'origine.

### Sécurité

- Accès, codes à usage unique et consoles web liés plus étroitement à la personne et revérifiés plus souvent.
- La passerelle garde ses propres repères : fin du journal, clés SSH validées, plage en vigueur. Une base modifiée à la main se voit.
- Une ligne d'audit que la base refuse part dans le journal du système.
- Services sans vidage mémoire ; unités de la mise à jour depuis le portail plus restreintes.

### Mise à niveau

- Lire [Depuis une version d'avant la v0.14.0](docs/procedures/upgrade.md#depuis-une-version-davant-la-v0140) : équipements SSH anciens,
  plage, rôles, unités systemd.
- Après la mise à jour ou une restauration, une ligne `reperes.crees` ou `journal.repere_different` est normale, une seule fois.

## v0.13.0 (non publiée, incluse dans v0.18.0)

Nouvelle interface, plus claire, et des pages pour mieux contrôler le bastion. L'authentification, les rôles, les droits et les
connexions aux équipements ne changent pas. La base passe à la version 22.

### Ajouté

- **Centre d'alertes** : échecs de connexion répétés, accès refusés, déblocages, connexions d'un administrateur complet et défauts du
  bastion, sur 24 heures ou 7 jours. *Vu* les retire du compteur sans rien effacer. Aucune alerte n'est envoyée à l'extérieur.
- **Fiche d'une session** : personne, équipement, motif, autorisation, durée, enregistrement, et chronologie tirée du journal.
- **Tableau de bord** : activité récente avec filtres, graphiques des sessions, santé du bastion. Il s'actualise seul, sans prolonger
  la session, et signale une donnée qui n'est plus à jour.
- **Recherche** en haut de page : équipements, utilisateurs et sessions, dans la limite des droits de chacun.
- **Journal d'audit** : filtres par période et par famille, détail d'une ligne, *Vérifier maintenant*, et export CSV de 50 000 lignes au
  plus. L'empreinte SHA-256 du fichier est inscrite au journal ; le fichier lui-même n'est pas signé.
- **Santé du bastion** : seuils du disque et enregistrements manquants.

### Modifié

- Nouvelle présentation de toutes les pages : menu latéral repliable, **Mes accès** en cartes avec filtres.
- Nouveaux noms : *Supervision* devient **Santé du bastion**, *Cibles et groupes* devient **Équipements et groupes**, *Journal* devient
  **Journal d'audit**. *Se connecter* remplace *Terminal SSH* et *Console web*.
- *Couper* une session demande une confirmation.
- Tableau de bord : le nombre de blocages demande la permission sur le journal, et celui des utilisateurs actifs la permission sur les
  utilisateurs.

### Sécurité

- Les refus d'ouverture sont inscrits au journal (`acces.refuse`), avec l'équipement et la cause.

### Mise à niveau

- Aucun réglage à changer. La base reçoit une colonne, une table et des index. Le type des sessions passées est complété
  d'après l'enregistrement ou le journal ; faute de trace, il s'affiche *Non connu*. Le journal n'est que lu.
- Revenir à une version antérieure passe par la [sauvegarde faite avant la mise à jour](docs/procedures/upgrade.md#5-revenir-en-arrière).
- Toute personne qui peut lire le journal peut aussi l'exporter : relire qui a cette permission.

## v0.12.0 (2026-12-31)

Renforcement de la sécurité : accès attestés par la passerelle, consoles web isolées et limitées, clés SSH à valider, essai réel
de la clé du coffre. La base passe à la version 20, qui ajoute des colonnes à cinq tables.

Contient aussi la v0.11.0, qui n'est pas publiée à part : transferts de fichiers en VNC et en SSH, conditions d'accès par groupe
de cibles ([détail](https://github.com/vigilium-project/Vigilium/blob/main/CHANGELOG.md#v0110-2026-12-31)).

### Ajouté

- Fiche d'une cible SSH, *Clé SSH de la cible* : inspecter la clé présentée, la comparer, la valider ou la remplacer, avec un motif et
  un nouveau code. Il n'est plus nécessaire de recréer la cible après une réinstallation.
- **Mes accès** : *Vos consoles web ouvertes*, pour fermer les siennes.
- `bastion vault-verify` : contrôle que la clé du coffre gardée hors ligne ouvre tous les secrets d'une sauvegarde, sans en
  afficher aucun. `test-restauration.sh` l'accepte en troisième argument.

### Modifié

- **Clé SSH jamais validée** : la connexion affiche un avertissement et s'inscrit au journal (`ssh.cle_non_validee`), mais n'est **pas
  bloquée**. C'est un choix, pour ne couper aucune cible existante à la mise à jour. Une clé différente de la clé retenue reste refusée.
- Consoles web : 5 ouvertes par personne et 50 au total, 20 requêtes à la fois par console, dont 4 connexions continues, et 200 au
  total ([réglages](CONFIGURATION.md#plafonds-des-consoles-web)). Les sessions VNC et SSH ne sont pas concernées, et rien de ce qui est
  en cours n'est coupé.
- Suivre un lien ne suffit plus à ouvrir une console ni à prolonger une session : il faut un envoi depuis une page du portail.

### Sécurité

- La passerelle vérifie elle-même le code et le motif avant chaque accès, puis scelle sa décision avec la clé du coffre. Le sceau porte
  sur la personne, la session, la cible, l'autorisation et la durée. Une ligne écrite autrement dans la base est refusée.
- Un code accepté ne ressert pas, même si la base est modifiée.
- Le portail refuse toute requête partie d'une autre page que les siennes, consoles web comprises.
- La validation d'une clé SSH est scellée elle aussi.

### Mise à niveau

- **Relire les autorisations avant la mise à jour** : les droits d'envoyer et de récupérer des fichiers valent maintenant aussi en SSH
  (mise à niveau de la v0.11.0).
- Les consoles web ouvertes pendant la mise à jour sont à rouvrir, et les déblocages exceptionnels en cours à refaire.
- Valider la clé de chaque cible SSH, après comparaison avec celle lue sur la cible.
- Une fois, contrôler la clé du coffre gardée hors ligne ([sauvegarder](docs/procedures/backup.md#vérifier)).

## v0.11.0 (2026-12-31)

Pas d'archive à ce numéro : cette version est publiée avec la v0.12.0.

Transferts de fichiers en VNC et en SSH, conditions d'accès par groupe de cibles. La base passe à la version 19, qui
ajoute trois colonnes.

### Ajouté

- **Explorateur de fichiers** pendant une session, avec cet ordinateur d'un côté et la cible de l'autre : fichiers et
  dossiers entiers, choix du dossier de destination, création d'un dossier. En VNC sur un poste UltraVNC, et en SSH par SFTP.
- Fiche d'une cible VNC ou SSH : *Dossier autorisé pour les transferts de fichiers*. Rien n'est lu ni écrit en dehors.
- **Conditions par groupe de cibles** : motif obligatoire et nouveau code, en plus de ceux des autorisations. La règle la plus
  stricte l'emporte toujours ([détail](docs/administration/users-and-roles.md#conditions-par-groupe-de-cibles)).
- **Réglages SMTP** : bouton *Tester l'envoi*, qui écrit à votre propre adresse et affiche la cause d'un échec.
- Page **Supervision** : état de la base, des services et de l'heure du serveur.
- Chaque archive contient l'inventaire de ses composants (`SBOM.cdx.json`, format CycloneDX), et le brouillon de version reçoit
  une attestation de provenance de GitHub. Une version publiée est ensuite vérifiée automatiquement.
- Contrôles du dépôt : scripts et mise à jour essayés aussi sur Ubuntu 26.04, mesure de couverture, liens externes.

### Modifié

- Transferts : le code n'est plus redemandé à chaque fichier. La session en cours a déjà satisfait les conditions de
  l'autorisation, et le droit est relu avant chaque opération.
- Un fichier déjà présent n'est remplacé qu'après accord de la personne.
- Formulaires de signalement sur GitHub.

### Sécurité

- La copie de passage sur le bastion est effacée après chaque transfert, réussi, raté ou annulé, et à la fin de la session. Le
  fichier d'origine n'est jamais supprimé.
- Chaque transfert est inscrit au journal avec son sens, son nom, sa taille, son résultat et son empreinte SHA-256.
- Sortir une cible d'un groupe qui porte des conditions, ou supprimer ce groupe, demande le droit de modifier les autorisations.
- Nouvelle dépendance : `github.com/pkg/sftp`, pour les transferts en SSH. Elle n'est utilisée que par la passerelle.

### Mise à niveau

- **Relire les autorisations avant la mise à jour.** Les droits *Envoyer des fichiers* et *Récupérer des fichiers* n'agissaient
  que sur les postes UltraVNC. Déjà cochés, ils valent maintenant aussi pour les cibles SSH de l'autorisation.
- Régler le dossier autorisé de chaque cible. Vide, il vaut `C:\Users` pour un poste, et le dossier personnel du compte cible en SSH.
- Une cible SSH doit offrir SFTP, activé d'origine par OpenSSH.

## v0.10.0 (2026-12-31)

Consoles web, installation et sessions VNC. La base passe à la version 18, qui ajoute deux tables.

### Ajouté

- Page **Paramètres** : la plage des équipements, qui limite les adresses atteintes par les consoles web, se règle dans le
  portail. Seule la passerelle l'écrit, avec un nouveau code à chaque changement
  ([réglage](CONFIGURATION.md#plage-des-équipements)).
- Une adresse par équipement pour les consoles web (`c1.console.`, `c2.console.`...) : plusieurs consoles restent ouvertes à la
  fois, sans rien partager. Sans DNS ou certificat pour ces noms, l'adresse commune continue de servir.
- Fiche d'une cible SSH ou VNC : *Changer l'adresse*, avec motif et nouveau code. Le mot de passe enregistré est gardé.
- Page **Fond de connexion** : image de la page de connexion au choix d'un administrateur complet, contrôlée et réencodée, avec
  retour au fond par défaut.
- VNC : bouton *Rafraîchir*, qui redemande une image complète. Elle est aussi demandée à chaque changement de taille ou d'écran.
- Installation : serveur DNS et serveur de temps internes, pays et fuseau horaire. Nouveaux scripts `changer-nom.sh` (nom et
  certificat) et `regler-dns.sh`, avec retour arrière.

### Modifié

- **L'installation ne pose plus aucune règle de pare-feu**, et ne demande plus les réseaux. Filtrer le serveur revient à
  l'administrateur ; `deploy/bastion.nft` reste livré comme modèle ([réseau et pare-feu](docs/architecture/network.md)).
- Heure : à défaut de serveur interne ou de serveurs publics authentifiés, ceux du pays, sans authentification. Un échec dit sa
  cause : DNS, port bloqué ou écart de date.
- VNC : une seule barre d'outils, et des panneaux par-dessus l'écran au lieu de le pousser vers le bas.
- `BASTION_FT_CAP` vaut 100 Mio par défaut, au lieu de 0. Le droit d'envoyer ou de recevoir un fichier reste à donner dans
  chaque autorisation.
- Documentation : nouvelles pages [clés et secrets](docs/security/key-management.md),
  [surveillance](docs/administration/monitoring.md), [compatibilité](docs/compatibility.md) et [tests](docs/testing.md). Flux
  internes et interdits ajoutés à la page réseau. Les limites connues sont dans le
  [modèle de sécurité](docs/architecture/security.md#6-limites-connues) ; `SECURITY.md` ne garde que le signalement.

### Corrigé

- Console web en HTTPS coupée par « EOF » avec les équipements qui ferment la connexion ou imposent HTTP/2.
- « Erreur interne » à l'ouverture d'une console : le message donne la vraie cause.
- Transfert de fichiers VNC toujours refusé par les réglages d'origine, limité à 64 Kio, et mal compris par le poste. Les
  fichiers passent par `C:\Users\Public\Documents`, l'arrivée est vérifiée, un fichier déjà présent n'est pas remplacé et
  un refus dit ce qui manque.
- Session expirée : les écrans VNC et SSH ramènent à la page de connexion.
- Une cible SSH ou VNC changée d'adresse restait liée à l'ancienne.
- Page **Mise à jour** : une commande à copier était suivie d'une virgule.

### Sécurité

- Réinitialiser un compte efface aussi ses clés FIDO2.
- L'adresse d'une cible reliée à un compte ne se modifie plus par sa fiche : la passerelle la contrôle, avec un nouveau code.
- Nouvelle dépendance : `golang.org/x/image`, pour l'image de la page de connexion. Elle n'est utilisée que par le portail,
  jamais par la passerelle.

### Mise à niveau

- Le pare-feu, le nom, le certificat et `BASTION_RESEAUX` déjà en place ne changent pas.
- Après la mise à jour, refaire le certificat et créer l'enregistrement DNS `*.console.` pour ouvrir plusieurs consoles à la fois :
  [deux étapes](docs/procedures/upgrade.md#depuis-une-version-davant-la-v0100).
- Enregistrer la plage des équipements dans la page **Paramètres**.
- Pour garder tout transfert de fichiers coupé, poser `BASTION_FT_CAP=0` sur la passerelle.

## v0.9.2 (2026-12-26)

Correction des consoles web. La base, l'installation et le pare-feu ne changent pas.

### Corrigé

- Une page dont les fichiers ou les liens commencent par `/` (`/assets/app.js`, `/login`) s'affiche. Elle restait blanche ou
  sans mise en forme, car ces adresses ne menaient pas à l'équipement.
- La connexion à un équipement par cookie tient. La passerelle garde ces cookies le temps de la console et les rend au seul
  équipement qui les a posés. Ses redirections et ses contrôles d'origine fonctionnent aussi.

### Sécurité

- L'adresse des consoles, `console.<nom du bastion>`, appartient entièrement à l'équipement. Elle ne donne toujours accès à
  aucune page du portail, et le portail refuse toujours les consoles sous son propre nom.
- Ouvrir une console efface ce que la précédente a laissé dans le navigateur : stockage, cache et cookies lisibles.
- Limites précisées : [consoles ouvertes en même temps](SECURITY.md#limites-connues), cookies créés par la page elle-même.

### Mise à niveau

- Rien à régler. Les consoles web ouvertes pendant la mise à jour sont à rouvrir depuis *Mes accès*.

## v0.9.1 (2026-12-26)

Installation et mise à jour en copier-coller, sans rien remplacer ni compiler. Le programme et la base ne changent pas.

### Ajouté

- `installer.sh` : première installation en quelques questions, avec retour arrière automatique du pare-feu. Un échec se
  reprend en relançant la même commande ([guide](INSTALLATION.md)).
- `mettre-a-jour.sh --derniere` : cherche, télécharge et installe la dernière version, avec les mêmes contrôles et la même
  confirmation ([guide](docs/procedures/upgrade.md)).

### Modifié

- Guides d'installation, de mise à jour et de sauvegarde : chaque bloc se colle tel quel et dit s'il a réussi. Le premier
  remet à l'heure un serveur dont l'horloge est fausse, cause de refus d'`apt`.
- Pare-feu livré : les correctifs Ubuntu passent par le seul compte `_apt`, au lieu d'une liste d'adresses qui se périmait.
  Le renouvellement DHCP est permis.

### Mise à niveau

- Serveur installé avant cette version : faire une fois
  [la section 1](docs/procedures/upgrade.md#1-préparer-le-serveur-une-seule-fois). Le pare-feu en place n'est pas changé.

## v0.9.0 (2026-12-25)

Première version numérotée, signée et publiée sur GitHub. Elle réunit les versions de développement résumées plus
bas.

### Ajouté

- Mise à jour signée : `mettre-a-jour.sh` vérifie la signature et l'empreinte avant d'extraire, demande
  confirmation, sauvegarde, essaie la migration sur une copie de la base, puis installe. `--verifier` contrôle sans
  rien modifier, `--revenir` ramène à une sauvegarde.
- Numéro de version dans le programme (`bastion version`), affiché dans le portail.
- `bastion backup FICHIER` contrôle la base avant et après la copie.
- Consoles web : déblocage exceptionnel possible, et *Relevé* de chaque console dans **Sessions**. L'écran n'est pas
  filmé ([limite connue](SECURITY.md#limites-connues)).
- Mise à jour depuis le portail, facultative et désactivée par défaut : le serveur télécharge et contrôle la version,
  un administrateur complet l'installe avec un facteur frais (code TOTP, ou code e-mail si l'administrateur
  l'a autorisé pour le sensible), et la page affiche le résultat
  ([mise à jour, section 7](docs/procedures/upgrade.md#7-mettre-à-jour-depuis-le-portail-facultatif)).
- Vérifications du bastion : heure synchronisée, services, dépendances et leurs versions, espace disque, clés,
  sauvegarde, pare-feu, certificat, journal, serveur de courriel. Avant l'installation (`verifier-bastion.sh --prerequis`), puis toutes
  les 15 minutes dans la page **Mise à jour**, avec quoi faire pour chaque défaut
  ([liste](docs/administration/maintenance.md#vérifications-automatiques)).
- `mettre-a-jour.sh` refuse, avant d'arrêter les services, un système jamais essayé ou une dépendance absente ou trop
  ancienne pour la nouvelle version.
- La page **Mise à jour** annonce la dernière version publiée sur GitHub, même quand l'installation depuis le portail
  reste désactivée.
- `regler-heure.sh --public` : l'heure vient de quatre serveurs publics, comparés entre eux et authentifiés (NTS). Le
  script vérifie qu'ils répondent et remet l'ancien réglage sinon. D'autres serveurs peuvent être choisis
  ([heure du serveur](docs/administration/maintenance.md#heure-du-serveur)).
- `mettre-a-jour.sh` : codes de sortie distincts selon l'issue.
- Changement du mot de passe d'une cible SSH depuis sa fiche, avec motif et nouveau code TOTP. Le bastion vérifie le
  nouveau mot de passe par une reconnexion et sait reprendre après une interruption. Désactivé par défaut
  (`BASTION_ROTATION`), conditions dans la
  [maintenance](docs/administration/maintenance.md#mot-de-passe-dune-cible).
- Deuxième facteur par e-mail, en plus du TOTP. Chaque compte a, au choix de l'administrateur, le TOTP, un code
  reçu par e-mail, ou les deux (au moins un ; jamais les deux exigés ensemble). La personne choisit lequel
  présenter à la connexion et devant une action sensible ; le code e-mail ne vaut pour le sensible que si
  l'administrateur l'autorise. Champ e-mail sur chaque compte, réglages SMTP dans le portail (administrateur
  complet), avis à l'ancienne adresse quand on change l'adresse d'un compte. Limite assumée : l'e-mail est un
  facteur plus faible que le TOTP ([limites connues](SECURITY.md#limites-connues)).
- Documentation complète : installation, configuration, architecture, utilisation, sauvegarde, restauration,
  dépannage, limites connues.
- Dépôt : règles de protection prêtes à importer, contrôle des dépendances chaque semaine, signalement privé d'une
  faille proposé à l'ouverture d'un ticket ([réglages](docs/procedures/github.md)).
- Règles de pare-feu facultatives, en commentaire, pour l'annuaire LDAPS et le collecteur de journaux.
- Licence AGPL-3.0. L'archive contient son texte (`LICENSE`) et ceux des composants (`licences/`).

### Modifié

- Scripts rangés dans `deploy/scripts/`, guide d'installation à la racine. Sur le serveur, rien ne change de place :
  les scripts restent dans `/opt/bastion`.

### Corrigé

- Après un déblocage exceptionnel, « Mes accès » montrait toujours la cible fermée, sans bouton pour l'ouvrir.
- Un code TOTP refusé lors d'un déblocage exceptionnel ramène au formulaire avec son message, au lieu d'une page
  d'erreur.
- Pare-feu : la procédure de retour arrière automatique laissait en place les nouvelles règles, donc le blocage.
  Elle vide maintenant les règles avant de remettre les anciennes.
- Ubuntu 26.04 : avec le pare-feu fourni, les serveurs de temps par défaut étaient bloqués et l'heure n'était plus
  tenue. Le pare-feu laisse maintenant sortir la négociation NTS (TCP 4460), pour le seul compte de chrony.
- Fiche d'un compte d'administration : le portail renvoyait, pour changer ses facteurs ou sa source, à une commande de
  la console qui n'existe pas. Le message dit maintenant qui peut le faire et comment.
- Documentation : un nouveau certificat du portail n'est pris en compte qu'après un redémarrage du portail, car
  systemd en remet une copie au démarrage. L'ancien guide disait le contraire.

### Sécurité

- Consoles web : le motif, le nouveau code TOTP et la coupure après inactivité cochés dans l'autorisation étaient
  ignorés. La passerelle les exige désormais. Une coupure, une fin de droits ou de plage horaire ferme aussi un écran
  d'équipement déjà ouvert, qui y échappait. Chaque console figure dans **Sessions**, avec *Couper*.
- Consoles web : une action (envoi de données, écran distant) est inscrite au journal avant de partir vers l'équipement.
  Si le journal ne répond plus, elle est refusée et la console se ferme.
- Consoles web : à l'arrêt du service, la passerelle attend la dernière ligne du relevé d'un écran encore ouvert.
- Retirer le déblocage exceptionnel à une autorisation met fin aux déblocages en cours.
- Les scripts lancés en root ne suivent plus un lien laissé dans le dossier des données, où les services peuvent
  écrire.
- Accès en lecture seule enfin tenu hors VNC. Sans le droit « Clavier et souris », une session SSH ne
  transmet plus aucune frappe à la cible, et une console web n'accepte que les consultations (GET, HEAD) :
  tout envoi (POST, bascule WebSocket) est refusé et journalisé. Avant, seul le VNC respectait ce droit ;
  le SSH donnait un terminal complet et les consoles web acceptaient les envois.
- **Sessions** et **Tableau de bord** affichent l'état réel d'une console web (lecture seule ou non) au
  lieu de toujours « Lecture seule ».
- Limites connues publiées dans [SECURITY.md](SECURITY.md#limites-connues).

### Mise à niveau

- Lecture seule désormais tenue en SSH et en console web : une autorisation sans le droit « Clavier et
  souris » qui servait jusque-là à agir (frappes SSH, envois web) ne le permet plus. Vérifier les
  autorisations SSH et web censées rester actives : cocher « Clavier et souris » là où la personne doit
  pouvoir agir, la laisser décochée pour une vraie lecture seule.
- Consoles web déjà ouvertes : à rouvrir après la mise à jour.
- Toute la configuration est conservée : comptes, cibles, droits, réglages, clé, certificat, pare-feu, unités systemd
  ([détail](docs/procedures/upgrade.md#ce-qui-est-conservé)). Un essai automatique le vérifie depuis d'anciennes bases.
- Autorisations qui exigeaient l'accord d'un tiers : elles donnent désormais accès directement. Les revoir avant
  d'ouvrir le portail ([détail](docs/procedures/upgrade.md#depuis-une-version-davant-la-v090)).
- Base : schéma 17, migration automatique au premier démarrage. Revenir en arrière demande de remettre la
  sauvegarde, ce que fait `--revenir`.
- Heure : la mise à jour ne touche pas au pare-feu en place. Dans cet ordre : `apt install chrony` (déjà présent sous
  Ubuntu 26.04), ajouter la ligne `4460` de `deploy/bastion.nft`, puis lancer `regler-heure.sh --public`.
- Installer d'abord la clé de confiance sur le serveur, une seule fois :
  [mise à jour, section 1](docs/procedures/upgrade.md#1-préparer-le-serveur-une-seule-fois). L'ancien script de
  mise à jour, non signé, ne doit plus servir.

## Versions de développement

Datées, jamais publiées. Résumé des changements ; le schéma de la base est indiqué quand il change.

### 2026-12-25

- **Ajouté** : déblocage exceptionnel hors plage horaire, sur nouveau code TOTP et motif, 60 minutes (schéma 14).
  Thème sombre automatique.
- **Modifié** : les identifiants se saisissent sur la fiche de la cible ; la page « Comptes cibles » disparaît.
- **Retiré** : approbation par un tiers. L'accès dépend du rôle, du groupe, de la plage horaire et du second
  facteur.

### 2026-12-24

- **Ajouté** : cibles d'un type unique, VNC, SSH ou Web (schéma 10) ; accès web sans identifiant enregistré, borné
  par `BASTION_RESEAUX` ; case « Poste UltraVNC » (schéma 11) ; favoris (schéma 12) ; identifiants reliés à la cible
  (schéma 13) ; suppression d'un utilisateur, sans effet sur le journal ; connexion par Active Directory ou LDAP
  (schéma 8) ; clés FIDO2 (schéma 9) ; commande `bastion backup`.
- **Modifié** : le projet prend le nom de Vigilium ; services, dossiers et programme gardent le nom `bastion`.
  Connexion directe quand ni motif ni TOTP ne sont exigés. Identifiant obligatoire pour une cible SSH.
- **Corrigé** : une mise à jour ne remplace plus les unités systemd en place, qui portent la configuration du site.
  Une adresse IP comme nom de bastion désactive FIDO2 au lieu d'empêcher le démarrage.

### 2026-12-23

- **Ajouté** : terminal SSH avec clé d'hôte épinglée, enregistrement et relecture ; console web HTTPS avec
  certificat épinglé, sur un sous-domaine à part ; page Supervision ; gel d'un enregistrement (schémas 2 à 7).
- **Sécurité** : transfert de fichiers UltraVNC durci ; sorties du pare-feu limitées aux réseaux des cibles.
