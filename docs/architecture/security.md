# Modèle de sécurité

Ce que Vigilium protège, contre qui, les règles que toute évolution du code doit respecter, et les
[limites connues](#6-limites-connues). Pour signaler une faille : [SECURITY.md](../../SECURITY.md).

## 1. Menaces prises en compte

| Situation | Protection | Ce qui reste possible |
| --- | --- | --- |
| Mot de passe d'un utilisateur volé | Second facteur toujours exigé, essais freinés | Vol de la session d'un poste déjà compromis |
| Portail compromis | Il n'a pas la clé du coffre ; la passerelle vérifie elle-même le code et scelle chaque accès | Agir au nom des utilisateurs connectés là où aucun code n'est exigé, modifier comptes, rôles et autorisations dans la base partagée |
| Vol de la base ou d'une sauvegarde | Secrets chiffrés, clé conservée à part | Lecture des noms, des adresses, des droits et du journal |
| Équipement malveillant ou remplacé | Empreinte épinglée en SSH et HTTPS, chaque console web sous sa propre origine | En VNC et HTTP, l'identité de la cible n'est pas vérifiée |
| Utilisateur légitime qui abuse | Droits limités, session enregistrée, journal, coupure | Ce que ses droits lui permettent, mais tracé |
| Administrateur qui s'accorde un accès | Cumuls refusés, personne ne modifie ses rôles | L'administrateur complet y échappe ; ses connexions sont signalées |
| Version piégée | Signature faite hors de GitHub, vérifiée avant extraction | Signature d'un code mal relu |
| Attaquant root sur le serveur | Aucune : il contrôle tout. Le journal déporté conserve la trace | Tout. D'où l'importance du durcissement et du collecteur distant |

## 2. Règles de sécurité à ne jamais casser

Toute évolution doit préserver ces propriétés. Une modification qui touche l'une d'elles doit le dire dans sa
pull request.

1. **Séparation du portail et de la passerelle.** Le portail ne charge jamais la clé du coffre et ne se
   connecte jamais à une cible. Leur seul lien est la socket Unix.
2. **Adresses des cibles contrôlées.** Tout accès à une cible passe par `dialPort` et `InNetworks`. Les réseaux
   viennent du compte de la cible. Une console web doit **aussi** être dans la plage des équipements, avec ou sans compte,
   comme un poste VNC sans mot de passe dès que cette plage est réglée. Seule la passerelle
   l'écrit, après contrôle du droit complet et d'un facteur frais, et elle la scelle avec la clé du coffre : une valeur
   écrite autrement est refusée. Tant qu'elle n'a jamais été réglée, `BASTION_RESEAUX` vaut. Une plage vide vaut refus.
   L'adresse d'une cible SSH ou VNC reliée à un compte ne change que par la passerelle, qui scelle de nouveau le mot de
   passe pour la nouvelle adresse, et le fait ressaisir hors du réseau déjà autorisé. **Aucun secret ne change de destination
   sans être ressaisi** : mot de passe SMTP, compte TeamPass et lien vers une fiche suivent la même règle. TeamPass est joint
   par `dialPort`, dans ses propres réseaux, avec un certificat épinglé. La boucle locale et les adresses non « global unicast » restent bloquées dans tous
   les cas.
   Un poste VNC **sans mot de passe** (mode « none ») n'a aucun compte dont opposer les réseaux : il est tenu à la plage des équipements
   dès qu'elle est réglée dans l'interface (une plage vide vaut refus), et avant tout réglage il n'est borné que par ces blocages
   permanents. C'est volontaire : forcer les réseaux d'un compte fermerait tout poste sans mot de passe, et relâcher les blocages
   permanents rouvrirait la boucle locale. À la différence d'une console web, `BASTION_RESEAUX` ne confine pas un poste sans mot de passe :
   seule la plage réglée et scellée dans l'interface le fait. Régler cette plage dès l'installation referme cette fenêtre.
3. **Épinglage d'empreinte.** Certificat des consoles web (`internal/confiance`, `internal/webproxy`) et clé
   d'hôte SSH : refus d'un équipement modifié. En HTTPS, un équipement inconnu est refusé tant qu'un administrateur n'a
   pas épinglé son certificat. En SSH, la première clé vue est retenue. Tant que
   personne ne l'a validée, chaque connexion le signale, à l'écran et au journal, **sans la bloquer** : c'est un choix
   ([limite connue](#6-limites-connues)). Une clé différente de la clé retenue est refusée. La validation est scellée par la passerelle. La
   vérification TLS ou SSH n'est jamais désactivée.
4. **Origine séparée pour les consoles web.** Chaque équipement a la sienne, `cN.console.<hôte>`, et le passage qui ouvre
   une console ne vaut que pour cette adresse. Sans DNS ou certificat pour ces noms, toutes partagent `console.<hôte>`. Le portail refuse
   `/web/` sous son propre nom, et n'expose aucune de ses fonctions sous celui des consoles : tout chemin y part
   vers l'équipement, sauf `/web/_ouvrir`, qui ouvre la console avec un passage à usage unique. Aucun cookie du
   navigateur n'est transmis à un équipement. Les siens sont gardés par la passerelle, à part pour chaque console.
   Le portail et chaque console n'admettent que ce qui part de leurs propres pages (`Origin`, `Sec-Fetch-Site`), et suivre un
   lien vers le portail ne change rien.
5. **Décision d'accès côté passerelle.** La passerelle vérifie elle-même le code et le motif, puis scelle sa décision avec
   la clé du coffre : personne, session du portail, cible, autorisation, motif et durée. Un ticket, une console ou un déblocage sans ce sceau est refusé, et un code accepté ne
   ressert pas. Chaque session passe par `access.Check` : rôle, groupe, autorisation
   active et plage horaire, plus le facteur frais (TOTP ou code e-mail, selon la configuration du compte), le
   motif et les durées exigés par l'autorisation. Le motif et le facteur frais peuvent aussi être exigés par un groupe de
   la cible : la règle la plus stricte l'emporte. Il n'y a pas d'approbation par un tiers. Le déblocage
   exceptionnel n'est accordé que sur facteur renouvelé (TOTP ou code e-mail selon le compte), borné,
   enregistré et journalisé. Une console web n'est pas filmée : le relevé de ses requêtes au journal tient lieu
   d'enregistrement. Il est obligatoire, et une action qui n'a pas pu y être inscrite ne part pas vers la cible. Les
   conditions sont refaites par `webControle` à chaque requête, et toutes les 3 secondes tant qu'une requête dure.
6. **Journal d'audit chaîné.** On n'écrit dans la table `audit` que par `audit.Log`. Une erreur d'écriture doit
   faire échouer l'action sensible.
7. **Enregistrer la sortie, jamais les frappes**, pour ne pas capturer un mot de passe. Le dossier est en
   `0700`, réservé à la passerelle.
8. **Politique de contenu (CSP) stricte.** Seul `style-src` est assoupli, sur les pages de terminal et de
   relecture SSH, car xterm.js crée ses styles à l'exécution. `script-src` reste strict partout.

**Mot de passe tenu par TeamPass.** La passerelle le lit à chaque connexion et ne garde rien. Coffre injoignable, certificat
ou adresse changés, fiche absente, lien modifié dans la base : l'accès est refusé. Activer ou non TeamPass est scellé aussi. Régler TeamPass et relier une fiche demandent un
administrateur complet et un facteur frais : relier fait partir un mot de passe vers un équipement.

**Transferts de fichiers.** Ils appliquent les règles ci-dessus, et les leurs :

- Un transfert n'existe que pendant une session VNC ou SSH ouverte par la même personne, et s'arrête avec elle.
- La passerelle relit l'autorisation et le droit d'envoyer ou de récupérer avant chaque opération. Masquer un bouton du portail
  ne compte pas comme un contrôle.
- Le navigateur ne donne qu'un chemin relatif au dossier autorisé de la cible. La passerelle contrôle chaque nom et refuse de
  suivre un lien, à chaque niveau.
- La taille est bornée par fichier et au total. La copie de passage est dans un dossier `0700` de la passerelle ; elle est effacée
  à la fin de chaque transfert, quelle qu'en soit l'issue, à la fin de la session et au démarrage du service.
- Un fichier déjà présent n'est remplacé que sur demande explicite. Le fichier d'origine n'est jamais supprimé.
- Chaque transfert et chaque refus sont au journal, avec l'empreinte SHA-256 du contenu passé par le bastion.

**Deuxième facteur par compte.** L'administrateur fixe, pour chaque compte, le TOTP, un code reçu par e-mail,
ou les deux (au moins un ; jamais les deux exigés ensemble). La personne présente l'un des facteurs à la
connexion et devant une action sensible ; le code e-mail ne vaut pour une action sensible que si
l'administrateur l'a autorisé pour ce compte. Un compte en e-mail seul ne peut pas s'inscrire un TOTP de
lui-même : la passerelle le refuse (`totpBegin`), l'administrateur seul fixe les facteurs. Le facteur est
toujours tranché côté passerelle (`facteurFrais`) ; le portail ne fait que proposer le choix. Voir les
[limites connues](#6-limites-connues) pour le cas du compte en e-mail seul et des écrans
VNC/SSH.

## 3. Chaîne de mise à jour

Elle décide du code exécuté en root sur le bastion. Elle a ses propres règles :

1. Rien n'est extrait ni exécuté avant que la signature, puis l'empreinte, ne soient vérifiées.
2. La clé privée de signature n'est jamais sur GitHub ni sur un serveur.
3. La liste des signataires d'un serveur n'est jamais modifiée par une mise à jour.
4. La mise à jour est demandée et confirmée par une personne, jamais par une tâche planifiée : sur le serveur, ou,
   si l'administrateur l'a activé, depuis le portail par un administrateur complet avec un facteur frais (TOTP
   ou code e-mail selon son compte).
   - Le portail et la passerelle ne transmettent qu'un numéro de version. Ils n'écrivent ni archive, ni commande, ni
     chemin, et le script root ne croit rien d'autre de la demande.
   - Le téléchargement tourne sous un compte à part, sans accès à la base ni aux secrets. Root refait la
     vérification de signature sur sa propre copie.
   - La demande est inscrite au journal d'audit avant d'être transmise.
5. Tout échec après l'arrêt des services ramène à l'état précédent.

`mettre-a-jour.sh`, `telecharger-version.sh` et `installer-version.sh` sont couverts par `test-maj.sh`, à compléter à chaque
changement. `test/procedure.py` rejoue en plus, sur une machine jetable, les blocs des guides d'installation et de mise à jour.

À l'installation, la clé publique vient du guide collé, jamais de l'archive : `installer.sh` enregistre la clé qui a servi au
contrôle. Le guide et l'archive venant tous deux de GitHub, comparer l'empreinte par un autre moyen reste conseillé.

## 4. Protection des secrets

Les secrets de la base sont chiffrés ou hachés. La clé qui les ouvre n'est remise qu'à la passerelle. Un mot de passe de
cible n'est jamais réaffiché ni envoyé au navigateur. Emplacement, protection, sauvegarde, rotation et révocation de chaque
clé : [gestion des clés et des secrets](../security/key-management.md).

L'image de la page de connexion, seul fichier que le portail garde, est contrôlée, réduite et réencodée par le portail, jamais
par la passerelle : un décodeur d'images n'a pas à tourner à côté de la clé du coffre. PNG, JPEG et WebP seulement.

## 5. Durcissement des services

Comptes sans shell, système de fichiers en lecture seule, aucun privilège acquis, appels système filtrés,
mémoire bornée, chien de garde de 30 secondes. Le portail a pour seul privilège d'ouvrir le port 443, la
passerelle aucun. Mesurer sur le serveur :

```bash
systemd-analyze security bastion-gateway bastion-portal
```

Les deux services refusent aussi tout vidage de leur mémoire et la ferment aux autres processus du même compte. Le reste du
serveur se durcit à part : [durcir le serveur](../administration/maintenance.md#durcir-le-serveur).

**Échange de clés.** Le bastion propose d'abord un échange hybride post-quantique, celui de Go en TLS (`X25519MLKEM768`) et
celui de `golang.org/x/crypto` en SSH (`mlkem768x25519-sha256`). L'échange obtenu dépend de l'autre côté : il est affiché et suivi, pas imposé.

## 6. Limites connues

Faits établis à la lecture du code, à prendre en compte avant de déployer.

| Limite | Conséquence | En attendant |
| --- | --- | --- |
| **Consoles web** : l'écran n'est pas filmé, même en déblocage exceptionnel. Le journal garde un relevé des requêtes | On sait quelles pages et quelles actions ont été demandées, pas ce qui a été vu ou saisi | Se fier aussi au journal de l'équipement ; compte nominatif sur chaque équipement |
| **Consoles web** : une page qui se rafraîchit seule compte comme une activité | La coupure après inactivité peut ne pas jouer | Durée maximale courte |
| **Consoles web en lecture seule** : le tri se fait sur la méthode HTTP (GET et HEAD passent, le reste est refusé) | Une consultation GET qui modifie l'équipement reste possible sur un matériel qui s'y prête | Réserver la lecture seule à des équipements dont les GET ne changent rien ; sinon accorder « Clavier et souris » et s'en remettre au journal |
| **Consoles web sans adresse propre** : tant que le DNS et le certificat ne couvrent pas `*.console.<nom du bastion>`, toutes partagent `console.<nom du bastion>` | Ouvrir une console ferme la précédente dans le même navigateur, et elles ne sont pas isolées l'une de l'autre. Le portail, lui, reste isolé | [Créer le nom et le certificat](network.md#noms-dns). La page **Paramètres** dit ce qui manque |
| **Plage des équipements** jamais réglée, ni dans le portail ni par `BASTION_RESEAUX` | Une console web reliée à un compte n'est tenue que par les réseaux de ce compte | Régler la plage dès l'installation |
| **Repères** (fin du journal, plage, clés SSH) : le fichier est renouvelé toutes les minutes | Une altération faite puis défaite dans la même minute peut ne pas être vue | Envoyer le journal vers un autre serveur |
| **Consoles web** : un équipement malveillant peut poser des cookies valables pour tout le domaine du bastion | Le portail peut devenir inaccessible dans ce navigateur, jusqu'à l'effacement des cookies. Rien n'est lu | Effacer les cookies du site ; ne pas rouvrir cet équipement |
| **Chiffrement post-quantique** : seul l'échange de clés est concerné, et seulement si l'autre côté le connaît. L'échange avec l'annuaire n'est pas mesuré | Un équipement ancien reste en échange classique ; les certificats et signatures le sont tous | Lire l'échange obtenu sur la fiche de l'équipement |
| **TeamPass** : essayé contre un serveur simulé. Le compte du bastion lit toutes les fiches qu'on lui partage | TeamPass en panne ferme l'accès aux équipements reliés. Qui prend la passerelle lit ces fiches | Compte en lecture seule sur les seuls dossiers utiles ; accès de secours hors bastion |
| **Consoles web** : seuls les cookies posés par le serveur de l'équipement lui sont rendus | Un équipement dont la page crée elle-même son cookie de connexion ne garde pas la connexion | Administrer cet équipement autrement |
| **VNC** : l'image et les frappes ne sont pas chiffrées entre le bastion et le poste, et l'identité du poste n'est pas vérifiée | Lecture ou usurpation possible par qui contrôle ce réseau | Réseau d'administration isolé |
| **Web en HTTP** : même situation | Mot de passe de l'équipement lisible sur ce réseau | Préférer HTTPS |
| **SSH** : une clé jamais validée est signalée, pas refusée | Interception possible lors de la première connexion, tant que personne n'a comparé la clé | Valider la clé de chaque cible sur sa fiche ; surveiller `ssh.cle_non_validee` au journal |
| **Portail compromis** : comptes, rôles et autorisations restent écrits par le portail, sans sceau. Ce qu'une personne y saisit passe par lui | Qui contrôle le portail peut s'accorder une autorisation sans code, et lire un mot de passe ou un code au moment où il est saisi. Il ne lit pas les secrets enregistrés, ne les envoie pas ailleurs et n'élargit pas les réseaux | Exiger un code sur les autorisations sensibles ; envoyer le journal vers un autre serveur |
| **SSH** : identification par mot de passe seulement | Pas de clé SSH vers les cibles | Mot de passe long, propre à chaque cible |
| Mots de passe des cibles : pas de changement périodique automatique ; à la demande pour SSH seulement, option désactivée par défaut | Rotation dépendante d'une procédure | Calendrier de changement |
| **Rotation SSH** : le compte doit être root ou pouvoir lancer `chpasswd` par `sudo` | Qui a ce droit peut changer tout mot de passe de la cible, root compris | Ne l'accorder que si ce compte administre déjà la machine ; sinon, changer le mot de passe à la main |
| **Deuxième facteur par e-mail** : un compte en e-mail seul s'authentifie par mot de passe et code reçu par e-mail | Une boîte e-mail compromise, avec le mot de passe, suffit à ouvrir une session : l'e-mail n'est pas un second facteur aussi fort que le TOTP | Réserver le TOTP, ou les deux facteurs, aux comptes d'administration ; soigner la sécurité de la messagerie |
| **Second facteur par e-mail** : les écrans VNC et SSH exigeant un code à la connexion restent au TOTP | Un compte en e-mail seul ne peut pas satisfaire ce MFA de connexion | Donner le TOTP (ou les deux facteurs) aux comptes qui ouvrent des sessions VNC/SSH exigeant un MFA |
| **Transferts** : le contenu des fichiers n'est pas analysé | Un fichier dangereux passe comme un autre, dans les deux sens | Antivirus sur les postes et les cibles ; ne donner le droit d'envoi qu'aux autorisations qui en ont besoin |
| **Transferts** : l'arrivée sur la cible est contrôlée par la taille, pas par une relecture du contenu | L'empreinte du journal est celle du fichier passé par le bastion | Comparer l'empreinte sur la cible pour un fichier important |
| **Transferts en VNC** : comme l'image, les fichiers ne sont pas chiffrés entre le bastion et le poste | Lecture ou modification possible par qui contrôle ce réseau | Réseau d'administration isolé ; préférer SSH quand il existe |
| Un attaquant **root** sur le serveur contrôle tout | Journal local falsifiable, secrets lisibles | Durcissement, collecteur distant |
| Un seul serveur, sans bascule automatique | Panne du bastion : plus d'accès par lui | Accès de secours hors bastion, contrôlé et tracé |

## 7. Bonnes pratiques de déploiement

1. **Isoler** le bastion dans un réseau d'administration, sur un serveur qui ne fait rien d'autre.
2. **Fermer les accès directs** aux cibles : leurs ports d'administration ne répondent qu'au bastion.
3. **Garder la clé du coffre hors ligne**, séparée des sauvegardes.
4. **Envoyer le journal** vers un autre serveur, avec d'autres administrateurs.
5. **Séparer les rôles**, deux administrateurs complets au plus, une revue des droits par trimestre.
6. **Donner au bastion des comptes réservés** sur les cibles, avec les seuls droits utiles.
7. **Appliquer** les correctifs Ubuntu et les nouvelles versions, **sauvegarder** chaque jour, **essayer** la
   restauration.

La mise en œuvre est décrite dans [INSTALLATION.md](../../INSTALLATION.md) et
[réseau et pare-feu](network.md).
