"""Validation analyste. Usage :
    python valider.py            # toutes les analyses pas encore décidées
    python valider.py 079 070    # seulement celles-ci (même déjà décidées)
Les décisions vont dans pipeline_output/validations.json, un fichier à part :
la tâche automatique ne peut donc pas les écraser.
"""
import json
import sys
from datetime import datetime
from pathlib import Path

DOSSIER = Path(__file__).resolve().parent / "pipeline_output"
SORTIE = DOSSIER / "validations.json"
CHOIX = {"v": "validee", "c": "corrigee", "r": "rejetee"}
NOMS = {"v": "valider", "c": "corriger", "r": "rejeter"}

# Propositions préparées avec un assistant IA. L'analyste confirme ou corrige.
# (décision, pertinence, MITRE, commentaire)
I, W, H = "Industrial", "Wavecome", "INT-HIST-2026"
PROPOSITIONS = {
    ("INT-SA-20261227-028", W): ("c", "faible", "aucune", "Domaine sans lien avec Wavecome."),
    ("INT-OSINT-20261227-001", I): ("c", "faible", "aucune", "Cible des societes de paiement en Chine, T1021 non justifiee."),
    ("INT-OSINT-20261225-033", I): ("c", "faible", "T1566.004", "Vishing, vise surtout la finance et le cloud."),
    ("INT-OSINT-20261225-033", W): ("c", "faible", "T1566.004", "Vishing, aucun lien direct avec le profil."),
    ("INT-OSINT-20261225-006", I): ("c", "moyenne", "T1102", "RAT visant SCADA, commande et controle via Telegram."),
    ("INT-INST-20261225-002", I): ("c", "moyenne", "T1190", "Faille ERP critique sans authentification, ERP utilise a verifier."),
    ("INT-OSINT-20261229-002", I): ("c", "moyenne", "T1133, T1190", "Passerelle VPN exposee, proche d'un scenario prioritaire."),
    ("INT-INST-20261227-002", I): ("c", "faible", "aucune", "debsbom non declare, T1021 non justifiee."),
    ("INT-INST-20261227-001", I): ("c", "faible", "aucune", "Produit concerne non declare, techniques non justifiees."),
    ("INT-INST-20261225-020", I): ("c", "moyenne", "T1190", "Execution de code sur automates, produit a verifier."),
    ("INT-INST-20261225-019", I): ("c", "moyenne", "T1190", "Serveur web d'automate, Siemens S7 non declare, a verifier."),
    ("INT-INST-20261225-019", W): ("c", "faible", "aucune", "Aucun automate Siemens dans un profil telecom."),
    ("INT-INST-20261225-018", I): ("c", "faible", "T1204.002", "Fichier piege a ouvrir, produit non declare."),
    ("INT-INST-20261225-018", W): ("v", "faible", "aucune", "Analyse correcte, produit absent du profil."),
    (H + "1230-079", W): ("c", "moyenne", "T1189", "Page web malveillante, FortiClient a verifier."),
    (H + "1230-071", I): ("r", "", "", "Doublon de la fiche 070 en francais."),
    (H + "1230-070", I): ("c", "moyenne", "T1190", "Serveur web expose, NGINX a verifier."),
    (H + "1230-116", W): ("c", "moyenne", "T1068", "Elevation de privileges, Exchange a verifier."),
    (H + "1230-115", W): ("c", "moyenne", "T1190", "Execution de code sans authentification, Zimbra a verifier."),
    (H + "1230-114", W): ("c", "faible", "T1078, T1068", "Plesk non declare, compte requis."),
    (H + "1230-104", W): ("c", "faible", "T1078", "cPanel non declare, compte requis."),
    (H + "1230-102", W): ("c", "faible", "T1190", "Joomla non declare, T1078 et T1133 non justifiees."),
    (H + "1230-094", W): ("c", "faible", "T1068", "Plesk non declare, elevation de privileges."),
    (H + "1230-091", W): ("c", "faible", "T1190", "WordPress et TeamCity non declares."),
    (H + "0101-027", I): ("c", "faible", "T1190", "Alerte de 2024, OFBiz non declare."),
    (H + "0101-026", I): ("c", "moyenne", "aucune", "Ubuntu utilise, versions a verifier, T1021 non justifiee."),
    (H + "0101-025", I): ("c", "faible", "aucune", "Ubuntu 14.04 non declare, T1021 non justifiee."),
    (H + "0101-023", I): ("c", "moyenne", "T1499.004", "Deni de service sur VPN SSL, equipement Cisco a verifier."),
    (H + "0101-014", W): ("c", "faible", "T1190", "Le resume affirme a tort que Wavecome utilise WordPress."),
    (H + "0101-013", W): ("c", "faible", "T1190", "Joomla non declare."),
    (H + "0101-011", W): ("c", "moyenne", "T1190", "Serveur web expose possible, NGINX a verifier."),
    (H + "0101-008", I): ("c", "moyenne", "aucune", "Ubuntu utilise, versions a verifier, techniques non justifiees."),
}
# Les identifiants HIST du 1er janvier sont en 2027.
PROPOSITIONS = {(k[0].replace("INT-HIST-20260101", "INT-HIST-20270101"), k[1]): v
                for k, v in PROPOSITIONS.items()}


def main():
    analyses = json.loads((DOSSIER / "analyses.json").read_text(encoding="utf-8-sig"))
    validations = json.loads(SORTIE.read_text(encoding="utf-8")) if SORTIE.exists() else {}
    if len(sys.argv) > 1:
        choisies = [a for a in analyses
                    if any(a["publication_id"].endswith(f"-{fin}") for fin in sys.argv[1:])]
    else:
        choisies = [a for a in analyses
                    if f"{a['publication_id']}|{a['entreprise']}" not in validations]
    choisies.sort(key=lambda a: a["score_regles"]["total"], reverse=True)

    for numero, a in enumerate(choisies, 1):
        r = a["resultat"]
        print("\n" + "=" * 60)
        print(f"{numero}/{len(choisies)}", a["publication_id"], "|", a["entreprise"], "| score", a["score_regles"]["total"])
        print("Pertinence IA :", r["pertinence_entreprise"])
        print("Résumé :", r["resume_analyse"])
        print("Hypothèse :", r["hypothese"])
        print("MITRE :", ", ".join(t["id"] for t in r["techniques_mitre"]) or "aucune")
        print("Alertes :", a["alertes"] or "aucune")

        prop = PROPOSITIONS.get((a["publication_id"], a["entreprise"]))
        if prop:
            print(f"\n>> PROPOSITION : {NOMS[prop[0]]} | {prop[1]} | {prop[2]}\n   {prop[3]}")

        reponse = input("[o] accepter la proposition, [v]alider, [c]orriger, [r]ejeter, "
                        "[q]uitter, Entrée pour passer : ").strip().lower()
        if reponse == "q":
            break
        accepte = reponse == "o" and prop is not None
        if accepte:
            reponse = prop[0]
        if reponse not in CHOIX:
            continue
        decision = {
            "decision": CHOIX[reponse],
            "analyste": "Anaïs AHOSSI",
            "date": datetime.now().isoformat(timespec="seconds"),
            "pertinence_ia": r["pertinence_entreprise"],
            "mitre_ia": [t["id"] for t in r["techniques_mitre"]],
            "proposition_assistee": accepte,
        }
        if reponse == "c":
            decision["pertinence_corrigee"] = prop[1] if accepte else input(
                "Pertinence (faible/moyenne/elevee) : ").strip()
            decision["mitre_corrige"] = prop[2] if accepte else input(
                "Techniques MITRE (ex: T1190) : ").strip()
        decision["commentaire"] = prop[3] if accepte else input("Pourquoi : ").strip()
        validations[f"{a['publication_id']}|{a['entreprise']}"] = decision
        SORTIE.write_text(json.dumps(validations, ensure_ascii=False, indent=2), encoding="utf-8")
        print("Enregistré.")


if __name__ == "__main__":
    main()