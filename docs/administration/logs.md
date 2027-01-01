# Journaux

Vigilium produit trois traces différentes :

| Trace | Contenu | Où | Conservation |
| --- | --- | --- | --- |
| **Journal d'audit** | Qui a fait quoi, sur quelle cible, quand, depuis quelle adresse | Base, page **Journal d'audit**, et copie dans journald | Sans limite dans la base |
| **Journal des services** | Démarrages, erreurs techniques | journald | Réglée par Ubuntu (`journald.conf`) |
| **Enregistrements** | Image ou texte des sessions, chiffrés | `/var/lib/bastion/recordings` | 30 jours, réglable |

## Journal d'audit

Chaque ligne porte un numéro, une date, un auteur, une adresse, un événement, un détail, et **l'empreinte de la
ligne précédente**. Modifier, retirer ou insérer une ligne rompt la chaîne. La base refuse en plus toute
modification et tout effacement.

Le portail contrôle la chaîne toutes les 10 minutes, et à la demande avec *Vérifier maintenant*. Depuis le serveur :

```bash
sudo /opt/bastion/bastion audit-verify      # « journal intact : N lignes »
```

> [!IMPORTANT]
> La chaîne prouve qu'une altération a eu lieu, elle ne l'empêche pas. Une personne root sur le serveur peut
> recalculer toute la chaîne. Seule la copie sur un autre serveur l'en empêche.

### Principaux événements

| Famille | Événements |
| --- | --- |
| Connexion au portail | `connexion.ouverte`, `connexion.fermee`, `connexion.refusee`, `connexion.cle`, `connexion.administrateur_complet`, `connexion.code_envoye` |
| Sessions VNC | `session.ouverte`, `session.fermee`, `session.refusee`, `session.echec`, `session.coupee` (VNC, SSH et web) |
| Sessions SSH | `session.ssh.ouverte`, `session.ssh.fermee`, `session.ssh.refusee`, `session.ssh.echec`, `ssh.cle_epinglee`, `ssh.cle_non_validee` (connexion vers une cible dont personne n'a validé la clé), `ssh.cle_refusee`, `cible.cle_ssh_inspectee`, `cible.cle_ssh_validee`, `cible.cle_ssh_remplacee` |
| Chiffrement vers les cibles | `cible.echange` (premier échange de clés obtenu, ou changé), `cible.echange_affaibli` (l'échange n'est plus hybride post-quantique alors qu'il l'était) |
| Consoles web | `session.web.ouverte`, `session.web.fermee`, `session.web.action`, `session.web.requete`, `session.web.refusee`, `session.web.lecture_seule` (envoi refusé, accès en lecture seule), `session.web.plafond` (trop de requêtes ou de consoles, une ligne par minute et par console), `session.web.fermeture_demandee` (console fermée par son utilisateur), `cible.cert_inspecte`, `cible.cert_epingle`, `cible.cert_retire`. La ligne de refus donne la cause : hors plage, DNS, délai, certificat |
| Fichiers et chat | `session.fichiers_ouverts` (explorateur ouvert, avec le dossier autorisé), `session.fichier` (transfert réussi : sens, nom, taille, SHA-256), `session.fichier_dossier` (dossier créé), `session.fichier_refuse`, `session.fichier_echec`, `session.chat` |
| Accès refusé | `acces.refuse` : ouverture refusée par la passerelle, avec l'équipement et la cause (droits, plage horaire, déblocage, code). Des refus identiques et rapprochés sont regroupés |
| Hors plage horaire | `acces.debloque`, `acces.debloque.annule` (déblocage non abouti) |
| Droits | `autorisation.*`, `role.*`, `plage.*` (plages horaires), `groupe.*`, `groupe_cibles.*`, dont les ajouts et retraits de membres (`.ajout`, `.retrait`) et `groupe_cibles.conditions` (motif et code exigés par un groupe) |
| Paramètres | `plage.modifiee` (plage des équipements, avec l'ancienne et la nouvelle valeur), `plage.modifiee.annule`, `fond.connexion.regle`, `fond.connexion.remis` |
| TeamPass | `coffre.modifie` (réglages), `coffre.essai`, `coffre.lien`, `coffre.lien_retire`, `coffre.echec` (mot de passe non lu, accès refusé, avec la cause). Jamais un mot de passe |
| Comptes et cibles | `utilisateur.*`, `cible.*`, `compte.*` (identifiant d'une cible), `secret.modifie`, `secret.rotation*`, `totp.inscrit`, `cle.*`, `motdepasse.change`, et `cible.adresse_demandee`, `cible.adresse_changee`, `cible.adresse_echec` (adresse d'une cible, avec le motif) |
| Enregistrements | `session.enregistrement` (fichier et empreinte), `enregistrement.relu`, `enregistrement.supprime`, `enregistrement.gele`, `enregistrement.degele`, `enregistrement.espace_faible`, `enregistrement.espace_insuffisant`, `enregistrement.espace_retabli`, `enregistrement.dossier_refuse` (dossier remplacé ou ouvert à d'autres comptes : les sessions à enregistrer sont refusées) |
| Mise à jour depuis le portail | `maj.demande`, `maj.demande.annulee` |
| Deuxième facteur et e-mail | `connexion.code_envoye` (code de connexion envoyé), `action.code_envoye` (code d'action sensible envoyé), `smtp.modifie` (réglages SMTP changés), `smtp.essai` (message d'essai, envoyé ou en échec), `utilisateur.facteur` (facteur d'un compte changé), `utilisateur.courriel_notifie` (ancienne adresse prévenue) |
| Contrôle | `alerte.vue` (alerte marquée comme vue, et par qui), `journal.exporte` (export CSV : nombre de lignes, filtre, empreinte SHA-256) |
| Repères de la passerelle | `reperes.crees` (premier démarrage, ou fichier absent), `journal.repere_different` (la fin du journal n'est plus celle que la passerelle avait retenue) |
| Serveur | `console.<commande>`, `certificat.expiration_proche`, `certificat.expire` |

Pour une console web, le chemin de chaque requête est inscrit avec le numéro de la session, jamais ses paramètres ni ses en-têtes, qui
peuvent contenir un mot de passe. `session.web.action` est écrit avant de relayer un envoi de données ou un écran
distant ; `session.web.requete` l'est à la réponse. Le *Relevé* de la page **Sessions** réunit ces lignes.

Une ligne que la base refuse d'écrire part dans journald, sous le message `ligne non inscrite au journal d'audit`. L'action sensible,
elle, échoue.

**Repères.** La base est partagée avec le portail : la chaîne ne dit pas si ses dernières lignes ont été retirées. La passerelle retient
donc, dans un fichier scellé du dossier des enregistrements, la dernière ligne vue. Après une restauration, l'écart est normal et
inscrit une fois. À tout autre moment, chercher qui a pu écrire dans la base.

### Événements à surveiller en priorité

`connexion.administrateur_complet`, `acces.debloque`, `acces.refuse` répétés, `ssh.cle_refusee`, `ssh.cle_non_validee`, `cible.cle_ssh_remplacee`, `console.full-admin-grant`,
`secret.rotation.echec`, `journal.repere_different`, `enregistrement.dossier_refuse`, `cible.echange_affaibli`, `coffre.modifie`, `coffre.lien`, `plage.modifiee`, `groupe_cibles.conditions`, `cible.adresse_changee`, `maj.demande`, `enregistrement.espace_insuffisant`, `connexion.refusee` répétés, et tout **trou dans les numéros** de ligne.

Le [centre d'alertes](monitoring.md#centre-dalertes) en montre une partie dans le portail. Il ne remplace pas une alerte sur le collecteur.

### Chercher et exporter

La page **Journal d'audit** filtre par texte, par période et par famille d'événements. Cliquer sur un événement ouvre la ligne entière,
avec son empreinte et celle de la ligne précédente.

*Exporter en CSV* reprend les filtres choisis, sur 50 000 lignes au plus, les plus récentes. Au-delà, la page prévient et le nom du
fichier le dit : réduire alors la période. Toute personne qui peut lire le journal peut l'exporter, et chaque export y est inscrit.

Le fichier **n'est pas signé**. Son empreinte est dans la ligne `journal.exporte`, protégée par la chaîne. Pour contrôler une copie :

```bash
sha256sum fichier.csv      # à comparer avec l'empreinte de la ligne journal.exporte
```

Ouvrir puis enregistrer le fichier dans un tableur change son empreinte : garder l'original. Une apostrophe précède les textes qu'un
tableur prendrait pour une formule.

## Consulter les journaux du serveur

```bash
journalctl -t bastion -f                                  # en direct
journalctl -t bastion -p err --since today
journalctl -t bastion -o cat --since today | grep '"msg":"audit"'
```

Les lignes sont en JSON. Une ligne `"level":"ERROR"` signale un vrai problème.

## Envoyer le journal vers un collecteur

Recommandé avant toute mise en service. Deux voies, au choix.

**Le plus simple : l'envoi intégré.** Dans la page **Paramètres**, section **Journal distant**, indiquer l'adresse et le port du
collecteur (6514 par défaut), au besoin épingler son certificat (PEM), puis activer. La passerelle recopie
alors chaque ligne du journal vers le collecteur en TCP chiffré par TLS (RFC 5424), reprend sans trou ni
doublon après une coupure, et le bouton **Tester l'envoi** vérifie l'adresse et le certificat. Enregistrer
est une action sensible (facteur frais). Ouvrir le port du collecteur dans le pare-feu.

**Ou par rsyslog (transport par l'OS).** rsyslog, fourni par Ubuntu, se charge du chiffrement, de la file
d'attente et de la reprise après une coupure.

1. Sur le collecteur (Graylog, Wazuh, rsyslog ou autre) : écouter en syslog TLS, port 6514, conserver en **ajout
   seul**, avec des administrateurs différents de ceux du bastion.
2. Sur le bastion :

   ```bash
   apt install rsyslog-gnutls
   install -d -m 0700 /etc/bastion/syslog      # y déposer ca.pem, client-cert.pem, client-key.pem
   cp deploy/rsyslog/50-bastion-audit.conf.example /etc/rsyslog.d/50-bastion-audit.conf
   nano /etc/rsyslog.d/50-bastion-audit.conf   # adresse et nom du collecteur
   rsyslogd -N1 && systemctl restart rsyslog
   ```

3. Ouvrir le port 6514 vers le collecteur dans le pare-feu.
4. Vérifier : se connecter au portail, puis retrouver la ligne `connexion.ouverte` sur le collecteur.

## Enregistrements

- Activés par autorisation, relus par les rôles qui ont **Relire un enregistrement**. Chaque relecture est
  inscrite au journal.
- Supprimés après 30 jours (`BASTION_REC_KEEP_DAYS`). Le journal garde leur empreinte.
- **Geler** un enregistrement, dans la page **Sessions**, le protège de cette suppression : à faire dès qu'un
  incident est soupçonné.
- Sous 2 Gio libres, une alerte est inscrite. Sous 512 Mio, les sessions à enregistrer sont refusées plutôt
  qu'ouvertes sans trace.

Les enregistrements et le journal contiennent des données personnelles : informer les personnes concernées, et
fixer les durées de conservation selon les règles qui s'appliquent à l'organisation.
