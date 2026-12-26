# Fichiers de déploiement

Mis en place par `scripts/installer.sh`, en suivant le [guide d'installation](../INSTALLATION.md).

| Fichier | Rôle |
| --- | --- |
| `systemd/` | Unités des services et des minuteurs, durcies |
| `sysusers.d/bastion.conf` | Comptes système sans shell |
| `bastion.nft` | Modèle de pare-feu, [adapté à l'installation](../docs/architecture/network.md#pare-feu-du-serveur) |
| `rsyslog/` | Envoi du journal vers un collecteur |
| `signataires-autorises` | Clés publiques autorisées à signer une version |
| `scripts/installer.sh` | [Première installation](../INSTALLATION.md#2-installer), en quelques questions |
| `scripts/mettre-a-jour.sh`, `scripts/lib-maj.sh` | [Mise à jour signée](../docs/procedures/upgrade.md), avec retour arrière |
| `dependances` | Système et versions que demande Vigilium, contrôlés avant installation et mise à jour |
| `scripts/verifier-bastion.sh` | [Vérifications du serveur](../docs/administration/maintenance.md#vérifications-automatiques), sans rien modifier |
| `scripts/regler-heure.sh` | [Serveurs de temps du bastion](../docs/administration/maintenance.md#heure-du-serveur) |
| `scripts/telecharger-version.sh`, `scripts/installer-version.sh` | [Mise à jour depuis le portail](../docs/procedures/upgrade.md#7-mettre-à-jour-depuis-le-portail-facultatif), facultative |
| `scripts/test-restauration.sh` | Contrôle d'une [sauvegarde](../docs/procedures/backup.md) |
| `scripts/maj-systeme.sh` | Compte les correctifs Ubuntu, sans rien installer |
| `scripts/test-maj.sh`, `scripts/verifier-securite.sh` | Contrôles pour le développement |
