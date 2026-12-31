# Dépannage

Commencer par ces commandes, en root :

```bash
/opt/bastion/verifier-bastion.sh                 # dit ce qui manque, et quoi faire
systemctl status bastion-gateway bastion-portal
journalctl -t bastion -p err --since -1h
/opt/bastion/bastion audit-verify
df -h /var/lib/bastion
```

La raison précise d'un refus est dans la page **Journal** : l'utilisateur ne voit qu'un message court.

## Un service ne démarre pas

| Message | Cause | Correction |
| --- | --- | --- |
| `BASTION_HOST est vide` | Nom du bastion non renseigné | `systemctl edit bastion-portal` |
| `clé du coffre invalide` | Fichier vide ou abîmé | Remettre la clé conservée hors ligne. **Ne pas en générer une nouvelle** |
| Erreur `status=243/CREDENTIALS` | Certificat ou clé absents de `/etc/bastion` | Vérifier les fichiers et leurs noms |
| `tls: private key does not match public key` | Le certificat et la clé ne vont pas ensemble | Déposer la bonne paire |
| `config annuaires` | Fichier LDAP invalide | Corriger le JSON, ou retirer `BASTION_LDAP_CONFIG` |
| `address already in use` | Un autre programme occupe le port 443 | `ss -ltnp 'sport = :443'` |

## Le portail ne répond pas ou refuse

| Symptôme | Cause probable | Correction |
| --- | --- | --- |
| Rien ne s'affiche | Pare-feu ou DNS | `getent hosts bastion.exemple.lan`, puis TCP 443 ouvert entre le poste et le bastion |
| « nom de serveur inconnu » | Adresse ouverte différente de `BASTION_HOST` | Utiliser le nom exact, ou corriger le réglage |
| Échec TLS d'un vieux navigateur | TLS 1.3 exigé | Mettre le navigateur à jour |
| « Trop d'essais » | Blocage temporaire | Attendre, ou `bastion user-unlock LOGIN` |
| Code TOTP toujours refusé | Heure décalée, ou code déjà utilisé | [Heure du serveur](../administration/maintenance.md#heure-du-serveur), heure du téléphone, attendre le code suivant |
| Code e-mail jamais reçu | Serveur SMTP non réglé, port fermé, certificat inconnu, adresse fausse, ou indésirables | *Tester l'envoi* dans **Réglages SMTP**, qui affiche la cause ([réglages](../../CONFIGURATION.md#envoi-des-e-mails-smtp)), adresse sur la fiche du compte, puis `journalctl -t bastion -p err` |
| Code e-mail refusé | Plus de 10 minutes, déjà utilisé, ou 3 essais ratés | Demander un nouveau code, une minute après le précédent |
| « ce compte n'est pas autorisé à valider les actions sensibles » | Compte en e-mail seul, e-mail non permis pour le sensible | [Deuxième facteur](../administration/users-and-roles.md#deuxième-facteur-dun-compte) du compte |
| Pas de bouton pour la clé FIDO2 | Bastion joint par adresse IP, ou aucune clé inscrite | Utiliser un nom DNS ; inscrire la clé dans **Mes clés** |
| Un compte d'annuaire ne se connecte plus | Annuaire injoignable, certificat, compte de service | Chercher `connexion ldap` dans les journaux ; port 636 du pare-feu |

## Une session ne s'ouvre pas

| Message au journal | Cause | Correction |
| --- | --- | --- |
| hors plage horaire | L'autorisation ne couvre pas cette heure | Modifier la plage, ou déblocage exceptionnel |
| nom de machine introuvable | Le serveur ne résout pas le nom de la cible | DNS, ou adresse IP sur la fiche |
| machine injoignable | Cible éteinte, port fermé, pare-feu | `nc -vz cible.exemple.lan 5900` depuis le bastion |
| adresse interdite : hors des réseaux du compte cible | L'adresse a changé, ou réseau mal saisi | Fiche de la cible, *Changer l'adresse* |
| aucun compte cible pour cette cible | Identifiants jamais saisis | Les saisir sur la fiche de la cible |
| secret illisible | Clé du coffre différente, ou fiche modifiée | Ressaisir le mot de passe ; si toutes les cibles sont touchées, contrôler la clé du coffre |
| mot de passe refusé | Mot de passe changé sur la cible | Le mettre à jour sur la fiche |
| ouverture non attestée par la passerelle | Accès demandé avant une mise à jour, ou base modifiée en dehors du bastion | Rouvrir depuis *Mes accès*. Si le message revient, examiner le journal |
| clé SSH retenue altérée dans la base | Validation modifiée en dehors du bastion | À examiner d'abord ; puis fiche de la cible, *Inspecter la clé* |
| clé d'hôte différente de la clé épinglée | Serveur réinstallé, **ou interception** | [Vérifier d'abord](../administration/maintenance.md#certificat-ou-clé-dune-cible) |
| espace disque insuffisant pour l'enregistrement | Moins de 512 Mio libres | [Libérer de l'espace](../administration/monitoring.md#espace-disque) |

## Je vois la cible, mais rien ne répond à mes actions

L'autorisation est en lecture seule. Cocher « Clavier et souris » sur l'autorisation si la personne doit agir. En console
web, le message est « Accès en lecture seule » et le journal porte `session.web.lecture_seule`.

## Une console web ne s'ouvre pas

| Symptôme | Cause | Correction |
| --- | --- | --- |
| Le navigateur ne trouve pas `console.…` | Nom DNS absent | [Créer le nom](../architecture/network.md#noms-dns) |
| Avertissement de certificat sur `console.…` | Nom absent du certificat | Certificat auto-signé : `/opt/bastion/changer-nom.sh`. Sinon, en demander un avec les [trois noms](../architecture/network.md#noms-dns) |
| « Aucune plage d'adresses » pour toutes les consoles | [Plage des équipements](../../CONFIGURATION.md#plage-des-équipements) vide | Page **Paramètres** |
| « hors de la plage » pour un équipement | Son adresse n'est pas dans cette plage | Page **Paramètres**, si l'équipement est légitime |
| Ouvrir une console ferme la précédente | Le DNS ou le certificat ne couvre pas `*.console.` | La page **Paramètres** dit ce qui manque |
| « accès refusé » juste après l'ouverture | Bastion nommé sans domaine (`bastion` au lieu de `bastion.exemple.lan`) : le navigateur juge `console.bastion` étranger et n'envoie pas son cookie | Donner au bastion un nom complet |
| « Console refusée : … » ou « Console fermée : … » | La raison est dans le message : durée, inactivité, plage horaire, coupure | Rouvrir depuis *Mes accès* |
| « Vous avez déjà 5 consoles web ouvertes » | Plafond par personne, consoles d'onglets fermés comprises | *Mes accès*, *Vos consoles web ouvertes* : en fermer une |
| « Trop de requêtes » ou « Le bastion a atteint son nombre maximal » | Un [plafond](../../CONFIGURATION.md#plafonds-des-consoles-web) est atteint ; le journal porte `session.web.plafond` | Réessayer ; si cela revient avec un équipement bavard, relever le plafond |
| Page blanche, sans mise en forme, ou connexion à l'équipement qui ne tient pas | Version antérieure à la v0.9.2 | [Mettre à jour](upgrade.md) |
| « 421 » ou « Misdirected Request » | L'équipement refuse d'être appelé par son adresse IP | Mettre son nom DNS dans l'adresse de la cible |
| Le message donne la cause : nom introuvable, délai dépassé, connexion refusée, certificat | DNS, pare-feu, port fermé ou cible éteinte, certificat non épinglé | DNS : `/opt/bastion/regler-dns.sh`. Certificat : fiche de la cible, *Inspecter le certificat* |

## Une session VNC s'affiche mal

| Symptôme | Correction |
| --- | --- |
| Carreaux manquants ou anciens | *Rafraîchir*, dans la barre, redemande une image complète |

## Un transfert de fichiers échoue

| Symptôme | Cause | Correction |
| --- | --- | --- |
| Pas de bouton *Fichiers* | Aucun droit de transfert dans l'autorisation, ou case *Poste UltraVNC* décochée | Autorisation, ou fiche de la cible |
| « désactivé sur le serveur » | `BASTION_FT_CAP` à 0 | [Réglage](../../CONFIGURATION.md) de la passerelle |
| VNC : le poste n'a pas répondu, ou interdit le transfert | Transfert désactivé dans UltraVNC, ou accord refusé par l'utilisateur du poste | Réglages du serveur UltraVNC |
| SSH : la cible n'offre pas SFTP | Équipement sans transfert de fichiers, ou SFTP désactivé | L'activer sur la cible, si elle le permet |
| Dossier autorisé absent, ou accès refusé par la cible | Dossier inexistant, ou fermé au compte utilisé par le bastion | Fiche de la cible, *Dossier autorisé*, et droits du compte sur la cible |
| Élément grisé dans la liste | Lien, raccourci ou fichier spécial : le bastion ne les suit pas | Aller dans le dossier réel, s'il est dans le dossier autorisé |
| Fichier trop grand | Taille au-delà de `BASTION_FT_CAP` | Le relever, ou découper le fichier |
| « Échecs : … » à la fin d'un dossier | Le reste est passé ; la cause est dans le message et au journal | Corriger, puis renvoyer ce seul fichier |

## Le journal est annoncé modifié

C'est un **incident de sécurité** jusqu'à preuve du contraire.

1. Ne rien réparer, ne pas redémarrer, ne pas restaurer.
2. Copier la base et les journaux pour l'analyse : `bastion backup`, `journalctl -t bastion`.
3. Comparer avec le collecteur distant : la première ligne différente indique où chercher.
4. Isoler le bastion du réseau si l'altération est confirmée, et changer les mots de passe des cibles.

## Demander de l'aide

Ouvrir un ticket avec la version (`/opt/bastion/bastion version`), les étapes et les messages d'erreur, **après avoir
masqué les noms et les adresses**. Pour une faille de sécurité, ne pas ouvrir de ticket : voir
[SECURITY.md](../../SECURITY.md).
