# Restaurer

| Situation | Procédure |
| --- | --- |
| Défaut après une mise à jour | [`mettre-a-jour.sh --revenir`](upgrade.md#5-revenir-en-arrière) |
| Base abîmée ou erreur de manipulation | [Restaurer la base](#restaurer-la-base) |
| Serveur perdu | [Reconstruire le serveur](#reconstruire-le-serveur) |

> [!CAUTION]
> Restaurer ramène les droits à la date de la sauvegarde. Un compte désactivé ou une autorisation retirée depuis
> **redevient actif**. Noter ces changements avant, d'après la page **Journal** ou le collecteur, et les refaire
> juste après.

## Restaurer la base

En root. La base actuelle est mise de côté, jamais effacée.

```bash
S=/var/backups/vigilium-quotidien/bastion-AAAA-MM-JJ.db
/opt/bastion/test-restauration.sh "$S"                       # doit réussir avant de continuer

systemctl stop bastion-portal bastion-gateway
A=/var/backups/bastion/ecartee-$(date +%Y%m%d-%H%M%S)
install -d -m 0700 "$A"
mv /var/lib/bastion/bastion.db* "$A/"                        # avec ses fichiers -wal et -shm
install -m 0660 -o bastion-gw -g bastion "$S" /var/lib/bastion/bastion.db
systemctl start bastion-gateway bastion-portal
```

Laisser l'ancien fichier `-wal` à côté d'une base restaurée la corromprait : `bastion.db*` les déplace ensemble.

**Avant de basculer**, contrôler que la clé du coffre ouvre cette sauvegarde :

```bash
/opt/bastion/bastion vault-verify "$S" /etc/bastion/vault-key
```

**Vérifier** : `bastion audit-verify`, connexion au portail, ouverture d'une session vers une cible. Cette dernière
prouve que la clé du coffre correspond à la base.

La passerelle inscrit une fois `journal.repere_different`, ou `reperes.crees` sur un serveur neuf : c'est normal après une
restauration. Le centre d'alertes le montre ; le marquer comme vu.

**Revenir en arrière** : arrêter les services, retirer la base restaurée et remettre les fichiers de `$A`.

## Si le script de mise à jour a échoué

Quand il annonce « RETOUR ARRIÈRE EN ÉCHEC », sa sauvegarde est dans `/var/backups/bastion/<date>/`. Suivre la
procédure ci-dessus avec `S=/var/backups/bastion/<date>/bastion.db`, et remettre aussi l'ancien programme avant
de redémarrer :

```bash
install -m 0755 /var/backups/bastion/<date>/bastion /opt/bastion/bastion
```

Une base déjà migrée par la nouvelle version ne s'ouvre pas avec l'ancienne : les deux se restaurent ensemble.

## Reconstruire le serveur

1. Faire l'étape 1 d'[INSTALLATION.md](../../INSTALLATION.md). **Avant l'étape 2**, déposer la clé du coffre conservée hors
   ligne dans `/etc/bastion/vault-key`, en `0400` : `installer.sh` la garde au lieu d'en créer une. La version doit
   être la même que celle de la sauvegarde, ou plus récente.
2. Remettre les unités systemd, leurs surcharges et le pare-feu sauvegardés.
3. Restaurer la base comme ci-dessus, contrôle de la clé compris : elle doit ouvrir tous les secrets de la sauvegarde.
4. Restaurer les enregistrements :

   ```bash
   tar -xzf enregistrements-AAAA-MM-JJ.tar.gz -C /var/lib/bastion
   chown -R bastion-gw:bastion /var/lib/bastion/recordings
   chmod 0700 /var/lib/bastion/recordings
   ```

5. Démarrer, vérifier, puis refaire les révocations faites depuis la sauvegarde.

Si l'ancien serveur a été **compromis** et non perdu, sa clé du coffre est à considérer comme connue de
l'attaquant : changer les mots de passe de toutes les cibles.

## Essai complet

Au moins une fois avant la mise en service, puis chaque trimestre : dérouler *Reconstruire le serveur* sur une
machine isolée, avec les vraies sauvegardes et la clé conservée hors ligne. Noter la date, la durée et ce qui a
manqué. Effacer ensuite cette machine : elle contient tous les secrets.
