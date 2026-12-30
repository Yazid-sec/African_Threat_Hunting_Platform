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

## Utiliser le collecteur 3.0

Version de travail partagee le 30 decembre 2026. Le collecteur recherche des publications utiles aux secteurs et technologies des profils YAML. Les pays declares dans ces profils ne limitent pas la veille au Maroc, au Burkina Faso, au Benin ou a la RDC.

### Installation du collecteur sous Windows

Git et Python 3 sont necessaires. Les essais ont ete realises avec Python 3.12. Les commandes suivantes concernent les dependances du collecteur ; les modules IA et le laboratoire ont leurs propres besoins.

    py -3 -m venv .venv
    .\.venv\Scripts\python.exe -m pip install requests==2.34.2 PyYAML==6.0.3 beautifulsoup4==4.15.0
    .\.venv\Scripts\python.exe .\collectors\collect_etendu.py --self-test

Lancer une collecte manuelle (veille recente et archives) :

    .\.venv\Scripts\python.exe .\collectors\collect_etendu.py --minutes 30 --requetes 600

Archives seules et etat de progression :

    .\.venv\Scripts\python.exe .\collectors\collect_etendu.py --historique --minutes 30 --requetes 600
    .\.venv\Scripts\python.exe .\collectors\collect_etendu.py --etat

### Couverture et qualification

- Le referentiel contient les 54 Etats africains membres de l'ONU, une entree EH pour le Sahara occidental, et les territoires RE, YT et SH. Il n'affirme pas couvrir toutes les denominations possibles.
- Dix archives sont actives dans neuf pays : Maroc, Benin, Cameroun, Djibouti, Togo, Tanzanie (deux archives), Ouganda, Ghana et Maurice. Vingt-six flux RSS sont configures. Une archive n'est pas encore integree pour chaque pays.
- Les sources Zambie, Nigeria, Rwanda et Burkina Faso sont desactivees dans cette version ; leurs motifs sont conserves dans la configuration. Telegram est desactive. OpenPhish/InternetDB exigent des domaines reels admissibles, absents des deux profils fictifs actuels.
- Un avis d'un CERT africain peut porter sur une vulnerabilite mondiale. Le pays de la source ne prouve pas qu'une attaque a eu lieu dans ce pays. Le statut REEL concerne la publication, pas une compromission d'Industrial ou de Wavecome.
- La pertinence par mots-cles reste a valider. Des noms ambigus (Mali, Chad, Maurice) peuvent provoquer des faux positifs ; les abreviations DRC/RDC ou les drapeaux seuls peuvent etre manques. Les pieces jointes non analysees sont indiquees dans les fiches.

### Donnees et reprise

- Les exports sont dans exports/, leurs preuves dans captures/collecte/, les bilans dans reports/ et le journal dans docs/journal-collecte.md. Conserver les preuves avec les exports.
- Les controles locaux communiques sur six exports des 29 et 30 decembre 2026 portent sur 156 fiches : champs requis presents, preuves presentes, aucune repetition d'identifiant, d'empreinte SHA-256 ou d'URL source dans ce lot ; 156 fiches lisibles par le chargement IA et aucune date de publication manquante. Cela ne constitue pas une validation analyste du contenu.
- Ce lot releve entierement de la famille institutionnelle. Le nombre d'archives ne remplace pas l'objectif de diversification des familles de sources du projet.
- Le checkpoint reports/collecte_historique_checkpoint.json reste propre au poste collecteur. Un nouveau clone reparcourt les sources et utilise les exports presents pour dedupliquer. Il ne reprend pas exactement la position de lecture d'un autre PC.
- Un document change peut produire une nouvelle fiche liee par mise_a_jour_de. Deux documents differents peuvent citer la meme CVE.
- La configuration du Planificateur Windows reste a terminer. La collecte manuelle est utilisable sans installer de tache ni fournir d'identifiants Windows.
