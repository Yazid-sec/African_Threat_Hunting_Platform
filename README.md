# African Threat Hunting Platform

Plateforme de Threat Hunting orientée vers les cybermenaces pouvant concerner des organisations africaines.

Parcours : collecte de renseignements, qualification dans MISP, priorisation, hypothèses de chasse, vérification dans Wazuh sur des données simulées.

## Équipe
- Fatima Ezzahra MONTASSIF : chef de projet et responsable chasse
- Yazid KABRE : collecte des renseignements et respect des règles éthiques
- Anais AHOSSI : analyse par le modèle IA local et scoring
- Dylan MAKOSSO : plateforme et environnement de laboratoire

## Structure
- `profiles/` : profils YAML des entreprises fictives (Industrial, Wavecome)
- `collectors/` : scripts de collecte et d'import
- `docs/` : rapport, architecture, cadre éthique, journal de collecte

Les entreprises, domaines, utilisateurs et données sont fictifs et servent uniquement au laboratoire.


## Fiabilité des collectes automatisées

- Le collecteur utilise un verrou local `.collecte_cti.lock` pour empêcher deux exécutions simultanées et limiter les exports en double.
- Chaque exécution écrit son propre bilan horodaté dans `reports/`; les bilans précédents ne sont plus écrasés.
- Le journal ajoute une ligne par exécution et évite de réinsérer une ligne strictement identique.
- Shodan InternetDB est un enrichissement des IP liées aux domaines observés, et non une source indépendante de découverte. Une même adresse IP déjà présente est ignorée; un changement d'IP peut constituer une nouvelle observation.
- Les sources publiques peuvent être indisponibles ou ne fournir aucun élément pertinent. Le collecteur ne fabrique pas de données pour atteindre un volume cible.
