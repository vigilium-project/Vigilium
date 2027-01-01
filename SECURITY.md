# Politique de sécurité

> [!IMPORTANT]
> Vigilium est en développement et fourni sans garantie. **Aucun audit externe indépendant n'a été
> réalisé.** Les [contrôles internes](docs/testing.md#contrôles-de-sécurité) ne le remplacent pas. Version 0.x : à valider
> dans votre environnement avant la production.

## Versions maintenues

| Version | Correctifs de sécurité |
| --- | --- |
| Dernière version publiée | Oui |
| Versions précédentes | Non : mettre à jour |

## Signaler une faille

**Ne jamais décrire une faille dans un ticket, une discussion ou une pull request.**

1. Ouvrir l'onglet **Security** du dépôt, puis **Report a vulnerability**. Le signalement n'est visible que des
   mainteneurs.
2. Si ce bouton n'est pas proposé, ouvrir un ticket qui demande seulement un contact privé, sans aucun détail.

Indiquer :

- la version (`/opt/bastion/bastion version`) et la partie touchée ;
- les étapes pour reproduire, sur une installation d'essai ;
- ce qu'obtient un attaquant, et avec quels droits de départ.

Ne joindre ni secret, ni base, ni enregistrement, ni adresse interne réelle.

### Veille

Chaque jour, un contrôle automatique compare la version publiée et le code en cours aux failles connues de Go et de ses
bibliothèques. Un échec prévient le mainteneur. Il ne trouve que des failles déjà publiées, et ne remplace pas un audit.

Une version qui corrige une faille de Vigilium le dit en tête de ses notes, avec la mention **Correctif de sécurité**. Le serveur ne
l'installe jamais seul : la page **Mise à jour** ou `mettre-a-jour.sh --verifier --derniere` dit si elle est disponible.

### Traitement

Le projet est tenu sur du temps personnel. Ces délais sont des objectifs, pas un engagement :

| Étape | Objectif |
| --- | --- |
| Accusé de réception | 7 jours |
| Première analyse et gravité | 14 jours |
| Correctif d'une faille grave | Le plus tôt possible, avant toute autre évolution |
| Publication des détails | Après la version corrigée, en accord avec la personne qui a signalé |

La personne qui signale est citée dans le [journal des versions](CHANGELOG.md), sauf si elle préfère rester
anonyme.

Tester sur sa propre installation est bienvenu. Ne jamais tester l'installation d'un tiers sans son accord.

## Limites connues

Les limites de sécurité, avec la précaution à prendre pour chacune, sont publiques :
[modèle de sécurité, section 6](docs/architecture/security.md#6-limites-connues). Un point déjà décrit là n'a pas
besoin d'être signalé, sauf s'il va plus loin que ce qui est écrit.

Bonnes pratiques avant un déploiement : [section 7](docs/architecture/security.md#7-bonnes-pratiques-de-déploiement).
