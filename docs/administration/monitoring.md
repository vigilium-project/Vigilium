# Surveiller Vigilium

Ce que le bastion contrôle lui-même, ce qu'il ne voit pas, et par où commencer quand un point est signalé.

## En bref

| À surveiller | Où | Alerte à prévoir |
| --- | --- | --- |
| Services, heure, sauvegarde, certificat, dépendances | Page **Mise à jour** ou `verifier-bastion.sh` | Code de sortie 1 du script |
| Portail, passerelle, base, services, heure, espace disque, version | Page **Santé du bastion** | Moins de 2 Gio libres |
| Échecs de connexion, refus, déblocages, défauts du bastion | Page **Centre d'alertes** | Sur le collecteur distant : cette page n'envoie rien |
| Base et journal d'audit | Vérifications automatiques, `audit-verify` | Chaîne rompue |
| Accès et actions sensibles | [Événements à surveiller](logs.md#journal-daudit) | Sur le collecteur distant |
| Serveur éteint ou injoignable, processeur, mémoire | **Outil extérieur** : Vigilium ne les mesure pas | Port 443 muet, serveur saturé |

**Vigilium n'envoie aucune alerte à l'extérieur** : ses pages et son journal les montrent, il faut les ouvrir. Les alertes se règlent sur le collecteur
de journaux ou sur l'outil de supervision.

## Page Santé du bastion

Ouverte à qui peut voir les sessions ou les enregistrements. Elle distingue ce qu'elle mesure à l'instant de ce qu'elle
relit :

| Ligne | Source |
| --- | --- |
| Portail, passerelle, base de données | Mesurés depuis 30 secondes au plus ; la base par une écriture d'essai, annulée aussitôt |
| Stockage | Chiffres de la passerelle. À surveiller à partir de 85 % ou sous 2 Gio libres, en défaut à partir de 95 % |
| Enregistrements manquants | Fichiers attendus et absents du dossier |
| Certificats | Celui du portail, et ceux des équipements qui expirent dans les 30 jours |
| Services, heure du serveur | Dernier [contrôle automatique](#vérifications-automatiques), avec sa date. Passé 45 minutes, leur état est dit inconnu |
| Journal | Chaîne revérifiée toutes les 10 minutes, ou avec *Vérifier maintenant* |

Le détail d'un défaut (nom d'un service, source de temps) n'est montré qu'à l'administrateur complet. Les autres voient l'état
seul. Aucun chemin ni secret n'y figure.

Le **tableau de bord** reprend ces points et s'actualise seul, sans prolonger la session. Si l'actualisation échoue, il le dit et grise
l'état affiché : une ancienne valeur n'est jamais présentée comme actuelle.

## Centre d'alertes

Ouvert à qui peut lire le journal. Il réunit, sur 24 heures ou 7 jours :

- les échecs de connexion répétés, les accès refusés, les déblocages exceptionnels et les connexions d'un administrateur complet ;
- pour qui voit aussi la page **Santé du bastion** : passerelle ou base en défaut, disque, enregistrements manquants, certificats,
  services et heure du serveur ;
- un journal modifié, signalé tant que sa chaîne est rompue ;
- une fin de journal différente de son repère, un dossier d'enregistrements refusé, un échange de clés affaibli vers un équipement,
  un mot de passe non lu dans TeamPass.

*Vu* retire l'alerte du compteur **pour tout le monde**, sans rien effacer : elle reste affichée avec le nom de la personne, et
l'action est inscrite au journal. Un fait nouveau la fait reparaître. Un défaut qui dure est rappelé chaque jour.

## Vérifications automatiques

Toutes les 15 minutes, `bastion-verifs.timer` contrôle le serveur, sans rien modifier. La page **Mise à jour**,
réservée à l'administrateur complet, affiche le résultat et quoi faire. Un point « à corriger » sur le serveur
apparaît aussi dans le bandeau en haut du portail.

| Point | À corriger | À surveiller |
| --- | --- | --- |
| Système, dépendances | Système jamais essayé, paquet absent ou trop ancien | Redémarrage en attente |
| Heure du serveur | Horloge non synchronisée | Aucun service de temps actif ; un seul serveur, sans authentification |
| Services | Passerelle ou portail arrêté, ou absent du démarrage ; tâche en échec | |
| Espace disque | Moins de 512 Mio | Moins de 2 Gio |
| Secrets du serveur | Clé du coffre ou du certificat lisible par un autre compte que root | |
| Sauvegarde | La dernière a plus de 48 h | Aucune dans le dossier attendu |
| Pare-feu | nftables a refusé les règles | nftables absent du démarrage |
| Clé des versions, recherche sur GitHub | | Liste des signataires invalide ; recherche en échec |
| Passerelle, journal d'audit | Pas de réponse ; chaîne rompue | |
| Certificat du portail | Expiré, ou un nom du bastion y manque | Expire dans moins de 30 jours |
| Serveur, réglage du chiffrement | Variable `GODEBUG` qui affaiblit TLS | SSH du serveur ouvert aux mots de passe. Correctifs automatiques coupés : simple information |
| Correctifs Ubuntu | | Correctif de sécurité en attente, décompte arrêté |
| Serveur de courriel | Un compte n'a que le code e-mail comme 2e facteur, mais l'envoi n'est pas configuré | |

La même liste à la demande, avec un code de sortie 1 s'il y a un défaut :

```bash
sudo /opt/bastion/verifier-bastion.sh
```

Si les sauvegardes sont ailleurs que dans `/var/backups/vigilium-quotidien`, l'indiquer à `bastion-verifs` par
`systemctl edit` ([BASTION_SAUVEGARDES](../../CONFIGURATION.md#vérifications-bastion-verifs)). Ces contrôles
disent que le bastion peut fonctionner. Ils ne remplacent ni une supervision extérieure, qui seule voit un serveur
éteint, ni un audit de sécurité.

## Services

```bash
systemctl status bastion-gateway bastion-portal
systemctl list-timers 'bastion-*'
```

systemd redémarre un service qui s'arrête sur une erreur ou ne répond plus pendant 30 secondes. Il borne sa mémoire à 1 Gio
pour la passerelle et 512 Mio pour le portail. Des redémarrages répétés sont donc à examiner, même si le portail répond :

```bash
journalctl -u bastion-gateway -u bastion-portal --since today
```

## Base et journal d'audit

`audit-verify` relit toute la chaîne du journal, sans rien modifier. Un défaut se traite selon le
[dépannage](../procedures/troubleshooting.md#le-journal-est-annoncé-modifié).

## Espace disque

La page **Santé du bastion** montre l'espace occupé et libre. Pour en gagner : réduire `BASTION_REC_KEEP_DAYS`, ou
agrandir le disque. Ne pas supprimer de fichiers à la main dans `recordings`.

## Trouver la cause

1. Lire la page **Mise à jour** : chaque défaut y est suivi de ce qu'il faut faire.
2. Lire les [journaux du serveur](logs.md#consulter-les-journaux-du-serveur).
3. Chercher le message dans le [dépannage](../procedures/troubleshooting.md).

Avant de partager un extrait de journal, en retirer les noms, les adresses et les motifs de connexion.
