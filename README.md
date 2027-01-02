# African Threat Hunting Platform

Plateforme de Threat Hunting orientée vers les cybermenaces pouvant concerner des organisations africaines.

Parcours : collecte de renseignements, qualification dans MISP, priorisation, hypothèses de chasse, vérification dans Wazuh sur des données simulées.

## Équipe

- Fatima Ezzahra MONTASSIF : chef de projet et responsable chasse
- Yazid KABRE : collecte des renseignements et respect des règles éthiques
- Anais AHOSSI : analyse par le modèle IA local et scoring
- Dylan MAKOSSO : plateforme et environnement de laboratoire

## Structure

- `profiles/` : profils YAML des entreprises fictives Industrial et Wavecome
- `collectors/` : collecte et import
- `exports/` : fiches de renseignements
- `captures/collecte/` : preuves associées aux fiches
- `reports/` : bilans et état local de reprise
- `docs/` : rapport, architecture, cadre éthique et journal de collecte
- `scripts/collecte_et_push.ps1` : lancement quotidien sous Windows et publication des données

Les entreprises, domaines, utilisateurs et données du laboratoire sont fictifs. Les publications publiques collectées restent des renseignements au niveau pays ou secteur ; elles ne prouvent pas une compromission des entreprises du laboratoire.

## Collecteur 3.1 sous Windows

La veille et les archives utilisent le même fichier `collectors/collect_etendu.py`. Aucun second collecteur historique n'est nécessaire.

### Familles préparées

| Famille | Source et contenu |
| --- | --- |
| `institutionnel` | Archives de CERT africains et flux institutionnels |
| `osint` | Articles techniques et actualités publiques sélectionnés selon les profils et la géographie |
| `flux_cti` | Domaines signalés dans Phishing.Database, filtrés par extension africaine |
| `telegram` | Consultation manuelle des aperçus publics et réception privée des notes originales de l’analyste ; collecte automatique désactivée |
| `telemetrie_reseau` | Observations IODA de perturbations de connectivité Internet par pays |

Le dark web est désactivé dans cette version. La télémétrie réseau est proposée comme cinquième famille à la place de cette collecte. **Le cahier des charges BF-06 demande explicitement le dark web depuis Whonix : l'encadrant doit accepter ce remplacement pour valider cette exigence.** IODA ne remplace pas non plus un inventaire de surface exposée demandé par BF-08.

Le bilan distingue les familles configurées, celles consultées avec succès et celles ayant produit de nouvelles fiches. Une source en erreur n'est pas comptée comme consultée. Un flux RSS et un canal Telegram du même éditeur ne constituent pas deux confirmations indépendantes d'un fait.

### Installation

Git et Python 3 sont nécessaires. Les essais locaux ont été réalisés avec Python 3.12. Les autres modules de l'équipe ont leurs propres dépendances.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install requests==2.34.2 PyYAML==6.0.3 beautifulsoup4==4.15.0
.\.venv\Scripts\python.exe -B .\collectors\collect_etendu.py --self-test
```

Lancer la veille récente et reprendre les archives :

```powershell
.\.venv\Scripts\python.exe -B .\collectors\collect_etendu.py --minutes 30 --requetes 600
```

Lancer uniquement les archives ou consulter l'état :

```powershell
.\.venv\Scripts\python.exe -B .\collectors\collect_etendu.py --historique --minutes 30 --requetes 600
.\.venv\Scripts\python.exe -B .\collectors\collect_etendu.py --etat
.\.venv\Scripts\python.exe -B .\collectors\collect_etendu.py --familles
```

`--historique` ne lance que les archives institutionnelles. Pour collecter les autres familles, utiliser la commande sans cette option. `--sans-historique` limite l'exécution à la veille récente.

La veille partage son budget entre les sources automatiques activées. Un groupe qui atteint son quota laisse les autres avancer. Les limites empêchent une exécution interminable ; elles ne garantissent pas un volume quotidien de fiches pertinentes.

### Couverture africaine

- Le référentiel contient les 54 États africains membres de l'ONU, une entrée EH pour le Sahara occidental et les territoires RE, YT et SH. Les pays des deux profils ne limitent pas la veille à quatre pays.
- Dix archives sont actives dans neuf pays : Maroc, Bénin, Cameroun, Djibouti, Togo, Tanzanie avec deux archives, Ouganda, Ghana et Maurice. Vingt-six RSS sont configurés. **Une archive n'est pas encore intégrée pour chaque pays.**
- Les sources de Zambie, du Nigeria, du Rwanda et du Burkina Faso restent désactivées pour les raisons précisées dans la configuration : incohérence de documents, refus HTTP ou lecture non validée.
- IODA parcourt les pays par groupes de huit, sur une fenêtre de 48 heures. Sa progression est conservée jusqu'à la fin de la fenêtre. Une réponse vide ne prouve pas l'absence de perturbation.
- Le plan de veille Telegram couvre le référentiel africain et les thèmes des profils. Il liste les canaux candidats, sans les interroger ; la couverture par pays n'est pas garantie.
- Les noms ambigus, les résumés courts et les langues peuvent provoquer des faux positifs ou des résultats manqués. La qualification humaine reste nécessaire.

### Qualification et sources

Un bulletin publié par un CERT africain peut concerner une vulnérabilité mondiale. Le pays de l'émetteur ne prouve pas qu'une attaque a eu lieu dans ce pays. Le statut `RÉEL` qualifie la publication ou l'observation publique, pas un incident confirmé chez Industrial ou Wavecome.

**Phishing.Database.** Le collecteur lit uniquement la liste de domaines. Il ne visite pas les domaines signalés et ne les résout pas en DNS. Une extension comme `.ma` ou `.za` ne localise ni les victimes ni l'hébergement. Ces fiches restent à qualifier et ne sont pas attribuées automatiquement à un profil fictif. La date d'observation est conservée ; aucune date de publication n'est inventée. La notice MIT et l'attribution sont jointes aux fiches et aux preuves. Le téléchargement est limité à un par exécution, dans le budget réseau.

- [Source et modalités d'accès](https://github.com/Phishing-Database/Phishing.Database/blob/master/README.md)
- [Licence MIT](https://github.com/Phishing-Database/Phishing.Database/blob/master/LICENSE)

Cette source remplace OpenPhish pour les nouveaux exports publiés sur GitHub. Les [conditions OpenPhish](https://openphish.com/terms.html) limitent la redistribution ; ce changement n'efface ni ne requalifie les anciennes données du dépôt.

**IODA / Georgia Tech.** Le collecteur interroge l'API publique et conserve une courte description factuelle avec l'attribution reçue. Une anomalie de connectivité a une cause indéterminée : panne, maintenance, coupure ou autre événement. Le code ne la présente pas comme une cyberattaque confirmée et ne transforme pas sa durée en preuve de rétablissement. La date d'observation est séparée de la date de publication, qui reste vide si elle n'est pas fournie. La licence du logiciel IODA n'est pas présentée comme une licence de redistribution de l'ensemble de ses données.

- [Documentation API IODA](https://api.ioda.inetintel.cc.gatech.edu/v2/docs)
- [Présentation des mesures IODA](https://www.caida.org/projects/ioda/)

**Telegram.** Les [conditions de licence de Telegram](https://telegram.org/tos/content-licensing) restreignent l'accès automatisé aux contenus et interdisent notamment leur moissonnage pour les usages liés à l'IA. Le projet utilisant une IA locale, la collecte automatique Telegram est désactivée dans cette proposition. Une source publique n'est pas une autorisation de copier ou d'analyser massivement ses messages. Le plan de veille propose cinq canaux publics à consulter manuellement, dont Digital Business Africa, Techbuild Africa, INSA Éthiopie et Africa Newsroom ; ce ne sont pas des connecteurs testés. Aucun accès direct à un canal illégitime, téléchargement, compte ou contournement n'est prévu.

#### Revue Telegram en deux étapes (Windows)

```powershell
.\.venv\Scripts\python.exe -B .\collectors\collect_etendu.py --plan-telegram
```

Le script affiche les aperçus publics, les thèmes et les pays du référentiel, sans faire de requête réseau. Sélectionner manuellement les observations pertinentes au niveau secteur/pays, rédiger ses propres notes sans nom de victime réelle, adresse personnelle, lien de vente ou texte recopié. Ne conserver que les preuves dont la conservation est autorisée, expurgées et revues. Le lot reste **hors du dépôt et hors du flux IA**.

Préparer un JSON (liste de notes) contenant pour chaque observation : `source_url` (lien exact de la publication publique), `date_publication`, `date_collecte` (AAAA-MM-JJ), `pays` (liste de codes), `resume` (note originale), `capture` (chemin relatif vers une preuve locale conservée dans le dossier du lot), `cotation_amiraute`, `tlp`, et les trois confirmations booléennes `redigee_manuellement`, `sans_donnees_personnelles`, `preuve_revue_et_autorisee`. Ne pas fondre les notes dans un corpus destiné à l'IA. Les validations automatiques ne prouvent pas l'absence de données personnelles ou l'existence d'une autorisation.

```powershell
.\.venv\Scripts\python.exe -B .\collectors\collect_etendu.py `
  --importer-notes-telegram "$env:USERPROFILE\Desktop\PIC_reception_telegram\notes.json" `
  --sortie-telegram "$env:USERPROFILE\Desktop\PIC_reception_telegram\reception.json"
```

Le dossier de réception doit exister. La commande prépare une liste privée à valider, ignore les URL dupliquées dans le lot et les exports Telegram connus des canaux du plan, et vérifie le lien aux profils YAML, les champs, les dates et la présence des preuves locales. Elle ne crée pas de fiches définitives dans `exports/`, ne fait pas de push et n'écrase aucun fichier. La réception n'est pas une preuve que BF-07 est validé ; l'encadrant doit confirmer le circuit permis, et tout partage ou traitement IA demande une autorisation spécifique.

CISA KEV reste un enrichissement des CVE présentes dans les documents. InternetDB est désactivé et n'est pas compté comme une famille indépendante. Aucun renseignement n'est fabriqué pour atteindre un quota ou remplir une famille.

### Données et reprise

- Chaque fiche a une preuve dans `captures/collecte/`. Les exports et preuves doivent rester ensemble.
- Les nouvelles collectes ont un bilan horodaté dans `reports/` et une ligne dans `docs/journal-collecte.md`.
- Les URL, domaines et observations IODA ont des identités stables pour la déduplication. Un document dont le contenu change peut produire une fiche avec `mise_a_jour_de`.
- Le checkpoint `reports/collecte_historique_checkpoint.json` reste local. Un nouveau clone reparcourt les sources et utilise les exports présents pour éviter les doublons ; il ne reprend pas exactement la position d'un autre PC.
- Les champs de diffusion restreinte présents dans la source, le titre ou le texte sont conservés avec la marque la plus restrictive. Le script de publication refuse une fiche ou preuve autre que `TLP:CLEAR`.
- Les contrôles communiqués sur les six exports des 29 et 30 décembre 2026 portent sur 156 fiches institutionnelles : champs et preuves présents, aucune répétition d'identifiant, d'empreinte ou d'URL dans ce lot. Ces contrôles techniques ne remplacent pas l'analyse du contenu.

### Planification à 7 h et publication

Après l'intégration des changements sur `main` et la mise à jour du dépôt local, ouvrir PowerShell avec le compte Windows habituel et exécuter :

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\collecte_et_push.ps1 -InstallerTache -Heure "07:00" -Minutes 30 -Requetes 600 -BranchePublication "main"
```

La tâche utilise la session Windows ouverte, sans demander de mot de passe ni de PIN. L'écran peut être verrouillé ; la session doit rester connectée. L'heure est celle configurée dans Windows. Le réveil depuis la veille est demandé, sous réserve du matériel et des réglages d'alimentation. Un PC complètement éteint ne peut pas exécuter la tâche. Une exécution manquée est demandée dès que les conditions le permettent.

La tâche peut fonctionner sur batterie, attend un réseau disponible et empêche deux lancements simultanés. L'ancienne définition est sauvegardée avant remplacement. L'installation réelle doit être faite sur le poste Windows ; elle n'a pas été exécutée dans l'environnement de préparation.

Afficher les réglages enregistrés :

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\collecte_et_push.ps1 -Etat
```

Tester la collecte et sa publication sans attendre 7 h :

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\collecte_et_push.ps1 -Minutes 5 -Requetes 80 -BranchePublication "main"
```

La publication utilise les identifiants Git déjà enregistrés pour ce compte Windows. Elle ne demande pas de connexion interactive. Elle prépare uniquement les exports de collecte, leurs preuves, les bilans et le journal. Elle ne publie pas automatiquement les modifications du code, des profils ou de la configuration.

Un index déjà préparé, des changements de code non publiés ou une branche différente entraînent le report de l'envoi. Si la branche distante a avancé ou divergé, le script conserve les données et s'arrête sans fusion ni push forcé. Un commit de données dont l'envoi a échoué est réessayé au lancement suivant. Les anciennes données et l'historique Git ne sont pas supprimés.

Les journaux sont dans `diagnostics/publication_github_YYYYMMDD.log`. Après la première exécution Windows, consulter le bilan et le résultat de la tâche ; une configuration enregistrée n'est pas encore la preuve d'une exécution réussie.

Références Windows : [compte d'exécution](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/new-scheduledtaskprincipal), [réglages de la tâche](https://learn.microsoft.com/en-us/powershell/module/scheduledtasks/new-scheduledtasksettingsset).
