# Sauvegarder

## Quoi

| Élément | Emplacement | Fréquence | Sans lui |
| --- | --- | --- | --- |
| **Clé du coffre** | `/etc/bastion/vault-key` | Une fois, **hors ligne, à part des sauvegardes** | Mots de passe des cibles, codes TOTP et enregistrements illisibles |
| Base | `/var/lib/bastion/bastion.db` | Chaque jour | Comptes, droits et journal perdus |
| Enregistrements | `/var/lib/bastion/recordings/` | Chaque jour, selon le besoin | Relectures perdues |
| Configuration | `/etc/systemd/system/bastion-*`, `/etc/nftables.conf`, `/etc/rsyslog.d/50-bastion-audit.conf` | Après chaque changement | À ressaisir |
| Certificat TLS | `/etc/bastion/tls/` | À son renouvellement, avec les secrets | À redemander |

Ranger la clé du coffre avec les sauvegardes de la base annulerait le chiffrement : qui vole l'une a l'autre.

Ne jamais copier `bastion.db` avec `cp` pendant que les services tournent : la copie peut être incohérente. La
commande `bastion backup` fait une copie sûre sans rien arrêter, et contrôle son intégrité.

## Chaque nuit

Ce bloc, à coller en root, crée le script de sauvegarde, le programme chaque nuit à 2 h 30 et fait la première sauvegarde :

```bash
(
set -eu
cat > /usr/local/sbin/sauvegarde-vigilium <<'FIN'
#!/usr/bin/env bash
set -euo pipefail
umask 077
dest=/var/backups/vigilium-quotidien
jour="$(date +%F)"
install -d -m 0700 "$dest"
/opt/bastion/bastion backup "$dest/bastion-$jour.db"
/opt/bastion/test-restauration.sh "$dest/bastion-$jour.db"
# tar rend 1 si un fichier change pendant la lecture : normal quand une session est en cours.
tar -czf "$dest/enregistrements-$jour.tar.gz" -C /var/lib/bastion recordings || [ $? -eq 1 ]
find "$dest" -type f -mtime +14 -delete
FIN
chmod 0700 /usr/local/sbin/sauvegarde-vigilium
echo '30 2 * * * root /usr/local/sbin/sauvegarde-vigilium 2>&1 | logger -t vigilium-sauvegarde' > /etc/cron.d/vigilium
/usr/local/sbin/sauvegarde-vigilium
ls -l /var/backups/vigilium-quotidien
echo "RÉUSSI : sauvegarde faite, puis chaque nuit à 2 h 30."
)
```

Les copies de plus de 14 jours sont effacées.

Un enregistrement en cours d'écriture au moment de la copie peut y être incomplet ; il sera entier dans la
suivante.

La page **Mise à jour** signale une sauvegarde qui n'avance plus depuis 48 heures.

## Sortir les copies du serveur

Une sauvegarde qui reste sur le bastion disparaît avec lui. La copier vers un autre système, de préférence :

- **tirée** par le serveur de sauvegarde, pour que le bastion ne puisse pas effacer les anciennes ;
- avec au moins une copie hors ligne ou non modifiable ;
- avec un accès aussi restreint qu'au bastion : la base contient les noms, les adresses et les droits.

## Vérifier

`test-restauration.sh`, lancé par le script ci-dessus, contrôle l'intégrité de la copie et du journal sans toucher
à la production. Il ne prouve pas que la **clé du coffre** conservée est la bonne : seule une
[restauration complète](restore.md#essai-complet) le montre.

## Sauvegardes de mise à jour

Chaque mise à jour garde l'état précédent dans `/var/backups/bastion/<date>/`. Ces copies servent au retour
arrière, ne sont jamais effacées automatiquement et ne remplacent pas la sauvegarde quotidienne.
