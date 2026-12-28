# Validation BF-13 — Scoring adapté au profil de l'entreprise

## Objectif

Vérifier qu'un même renseignement CTI peut obtenir des scores de pertinence différents selon les caractéristiques de chaque entreprise.

## Scénario testé

Renseignement CTI : vente d'identifiants VPN potentiellement compromis permettant un accès distant à un réseau d'entreprise.

Deux profils ont été utilisés :
- Industrial : entreprise industrielle disposant notamment d'un portail VPN, d'une technologie VPN SSL et d'un scénario prioritaire concernant les identifiants VPN compromis.
- Wavecome : opérateur de télécommunications dont le profil ne présente pas de correspondance significative avec cette menace.

## Résultats

### Industrial
- Pertinence : 3/3
- Fiabilité : 2/3
- Criticité : 2/3
- Score final : 12/27
- Priorité : Surveillance

### Wavecome
- Pertinence : 1/3
- Fiabilité : 2/3
- Criticité : 2/3
- Score final : 4/27
- Priorité : Faible

## Conclusion

Le test démontre que le moteur adapte la pertinence d'un renseignement CTI au profil de l'entreprise évaluée.

Pour une même information, Industrial obtient 12/27 tandis que Wavecome obtient 4/27.

Les règles de correspondance et les seuils de priorité restent provisoires et devront être évalués sur un jeu de données annoté.

Cette démonstration constitue une première validation fonctionnelle de BF-13.