# Gestion des clés et des secrets

Où est chaque clé, comment la sauvegarder, la changer et la révoquer. Cette page ne contient que des emplacements par
défaut. Ne jamais écrire, dans un ticket ou une documentation, où sont gardées les copies d'une installation réelle.

## Inventaire

| Secret | Où | Protection |
| --- | --- | --- |
| Mots de passe des cibles | Base | XChaCha20-Poly1305, liés à la cible, à l'identifiant et aux réseaux : recopiés ou modifiés, ils deviennent illisibles |
| Codes TOTP | Base | Même chiffrement, liés à l'utilisateur ; vérifiés par la passerelle |
| Codes e-mail (2e facteur) | Base | Hachés, liés à l'utilisateur et à l'usage (connexion ou action sensible), à usage unique et expirants |
| Mot de passe SMTP | Base | Scellé avec le serveur, le port et l'identifiant (`vault.SMTPContext`), ouvert par la seule passerelle, jamais réaffiché |
| Compte et clé d'API du bastion dans TeamPass | Base | Scellés avec l'adresse, le certificat, le réseau et le compte de TeamPass (`vault.CoffreContext`) |
| Mots de passe tenus par TeamPass | TeamPass | Lus à chaque connexion par la passerelle, jamais enregistrés. Le numéro de la fiche est scellé avec la cible et l'adresse de TeamPass |
| Mots de passe des utilisateurs | Base | Argon2id, jamais relisibles |
| Clé du coffre | `/etc/bastion/vault-key` | Lisible par root ; remise par systemd à la passerelle seule |
| Clé privée TLS | `/etc/bastion/tls/key.pem` | Lisible par root ; remise par systemd au portail seul |
| Clé de signature des versions | Hors du serveur et de GitHub | Phrase secrète, sur le poste de la personne qui publie |
| Enregistrements | `/var/lib/bastion/recordings/` | Chiffrés avec la clé du coffre |
| Clés d'hôte SSH et empreintes des certificats des cibles | Base | Publiques : elles servent à reconnaître la cible |
| Clés FIDO2 des utilisateurs | Base, partie publique seulement | La partie privée ne quitte pas la clé de la personne |

## Cycle de vie

| Clé ou secret | Sauvegarde | Changer | Révoquer ou réagir à une fuite |
| --- | --- | --- | --- |
| Clé du coffre | Une fois, hors ligne, [à part des sauvegardes](../procedures/backup.md#quoi) | [Changer la clé du coffre](../administration/maintenance.md#changer-la-clé-du-coffre) | [Fuite de la clé du coffre](#fuite-de-la-clé-du-coffre) |
| Mot de passe d'une cible | Avec la base | [À la main, ou par le bastion en SSH](../administration/maintenance.md#mot-de-passe-dune-cible) | Le changer sur la cible, puis sur sa fiche |
| Mot de passe SMTP | Avec la base | Page **Réglages SMTP** | Le changer sur la messagerie, puis dans cette page |
| Compte et clé d'API TeamPass | Avec la base | Page **Paramètres** | Les révoquer dans TeamPass, puis changer les mots de passe que ce compte pouvait lire |
| Mot de passe LDAP du compte de service | Avec la configuration | [Annuaire](../../CONFIGURATION.md#annuaire-active-directory-ou-ldap) | Le changer dans l'annuaire, puis sur le serveur |
| TOTP d'une personne | Avec la base | [Réinitialiser le compte](../administration/maintenance.md#reprise-après-la-perte-daccès) | Désactiver le compte, puis le réinitialiser |
| Clé FIDO2 d'une personne | Aucune : le TOTP est le secours | La personne en inscrit une autre dans son profil | Désactiver le compte ; la personne supprime la clé dans son profil |
| Clé d'hôte SSH, certificat d'une cible | Avec la base | [Vérifier, puis épingler de nouveau](../administration/maintenance.md#certificat-ou-clé-dune-cible) | Même procédure, après contrôle auprès de la personne qui administre la cible |
| Certificat TLS du portail | À son renouvellement, avec les secrets | [Remplacer le certificat](../administration/maintenance.md#certificat-du-portail) | Le faire révoquer par l'autorité qui l'a émis, puis le remplacer avec une clé neuve |
| Clé de signature des versions | Hors ligne, par la personne qui publie | [Publier une version, section 1](../procedures/release.md#1-créer-la-clé-de-signature-une-seule-fois) | [Clé perdue ou compromise](../procedures/release.md#6-clé-perdue-ou-compromise) |

## Clé du coffre

Elle est créée à l'installation et ouvre tous les secrets chiffrés de la base et tous les enregistrements. Perdue, ils
sont illisibles. Volée avec une sauvegarde, tout est lisible.

**Changer la clé :** la commande [`vault-rotate`](../administration/maintenance.md#changer-la-clé-du-coffre) rescelle
tous les secrets de la base avec une clé neuve, passerelle arrêtée. Ne jamais remplacer le fichier
`/etc/bastion/vault-key` à la main sans cette commande : tout ce que l'ancienne clé protégeait deviendrait illisible.

**Limite :** `vault-rotate` ne rechiffre pas les enregistrements déjà écrits, qui restent liés à l'ancienne clé.
Garder celle-ci hors ligne tant que d'anciens enregistrements ou d'anciennes sauvegardes doivent rester lisibles. La
protection repose aussi sur la séparation entre la clé et les sauvegardes.

### Fuite de la clé du coffre

La clé ne sert qu'avec la base ou une sauvegarde. Si les deux ont pu être copiées :

1. Changer les mots de passe de **toutes** les cibles : ce sont eux que l'attaquant peut lire.
2. Changer le mot de passe SMTP, le compte et la clé d'API TeamPass, et réinitialiser le TOTP de chaque compte.
3. Considérer les enregistrements copiés comme lus.
4. Prévoir un serveur neuf, avec une clé neuve : les anciens secrets y sont ressaisis, pas recopiés.

Garder l'ancienne clé hors ligne tant que d'anciens enregistrements doivent rester lisibles.

## Contrôler

- La copie hors ligne de la clé du coffre est relue, puis essayée lors de chaque
  [essai complet de restauration](../procedures/restore.md#essai-complet).
- Les [vérifications automatiques](../administration/monitoring.md#vérifications-automatiques) signalent une clé lisible par
  un autre compte que root et un certificat qui expire.
