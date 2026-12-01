# Validation de la détection VPN Industrial

Le renseignement simulé [INT-SIM-001](../../data-generators/renseignements_simules.json) décrit une vente fictive d’accès VPN SSL. Le [profil Industrial](../../profiles/industrial.yaml) indique une plage de 08 h à 17 h, avec 17 h exclues dans cette règle de test.

## Hypothèse et résultat

Une connexion VPN réussie avec un compte fictif en dehors de cette plage doit déclencher la règle Wazuh 110101. Les deux événements utilisent le même compte de test, ind-test01.

| Événement | Résultat dans wazuh-logtest |
| --- | --- |
| Connexion à 10 h | Témoin, règle 110101 non déclenchée |
| Connexion à 23 h | Règle 110101 déclenchée, niveau 7 |

Le 1er décembre 2026, le tableau de bord Wazuh a affiché une alerte de niveau 7 transmise par win11-test (agent 002). L’alerte a été enregistrée à 21:52:53 UTC et contient l’heure locale simulée de 23:00. Le journal provient de `C:\wazuh-lab\vpn.json`.

## Reproduction du test

1. Déposer la [règle](../../detection/vpn_simulation_rules.xml) dans `/var/ossec/etc/rules/` sur le manager. Vérifier que l’identifiant 110101 est disponible ou correspond déjà à cette règle. Valider la configuration avec `sudo /var/ossec/bin/wazuh-analysisd -t`, puis redémarrer le manager.
2. Configurer la collecte du fichier `C:\wazuh-lab\vpn.json` au format `json` dans la configuration locale de l’agent Windows. Créer le fichier, redémarrer l’agent et vérifier qu’il est actif.
3. Ajouter les deux [événements simulés](../../scenarios/industrial/INT-SIM-001-vpn.jsonl) au fichier surveillé, à raison d’un objet JSON par ligne. Si PowerShell signale un verrou, ouvrir le fichier en ajout avec partage lecture-écriture.
4. Dans la chasse aux menaces, filtrer sur `rule.id: "110101"` et l’agent Windows. Vérifier le niveau 7 et `data.heure_locale: 23:00` dans le détail de l’alerte.

Ce test valide la collecte et la détection dans Wazuh avec des journaux simulés. La plage horaire de cet essai est codée dans la règle. Le test ne couvre pas l’import MISP.
