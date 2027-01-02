"""Crée validations/pour_dylan.json avec les analyses validées ou corrigées."""
import json
import re
from pathlib import Path

RACINE = Path(__file__).resolve().parent
DOSSIER = RACINE / "pipeline_output"
SORTIE = RACINE / "validations" / "pour_dylan.json"


def lire(nom):
    return json.loads((DOSSIER / nom).read_text(encoding="utf-8-sig"))


validations = lire("validations.json")
# Fiches d'origine de la collecte : source, date, texte, CVE.
fiches = {}
for fichier in sorted((RACINE / "exports").glob("collecte_*.json")):
    for f in json.loads(fichier.read_text(encoding="utf-8-sig")):
        fiches[f.get("id")] = f
export = []
for a in lire("analyses.json"):
    v = validations.get(f"{a['publication_id']}|{a['entreprise']}")
    if not v or v["decision"] == "rejetee":
        continue
    r = a["resultat"]
    mitre = v["mitre_ia"]
    if v["decision"] == "corrigee":
        mitre = re.findall(r"T\d{4}(?:\.\d{3})?", v.get("mitre_corrige", "").upper())
    f = fiches.get(a["publication_id"], {})
    cves = set(f.get("vulnerabilites", []))
    cves.update(re.findall(r"CVE-\d{4}-\d{4,}", f.get("resume", "")))
    export.append({
        "id": a["publication_id"],
        "entreprise": a["entreprise"],
        "source": f.get("source_nom"),
        "source_url": f.get("source_url"),
        "date_publication": f.get("date_publication"),
        "cotation_amiraute": f.get("cotation_amiraute"),
        "texte_source": f.get("resume"),
        "cve": sorted(cves),
        "score_regles": a["score_regles"]["total"],
        "resume_analyse": r["resume_analyse"],
        "faits_observes": r["faits_observes"],
        "pistes_recherche": r["pistes_recherche"],
        "limites": r["limites"],
        "decision": v["decision"],
        "analyste": v["analyste"],
        "date_validation": v["date"],
        "commentaire": v["commentaire"],
        "proposition_assistee_ia": v.get("proposition_assistee", False),
        "pertinence": v.get("pertinence_corrigee") or r["pertinence_entreprise"],
        "mitre": mitre,
        "hypothese": r["hypothese"],
        "sources_journaux": r["sources_journaux"],
        "indicateurs": r["indicateurs_recherche"],
    })

# Les plus utiles d'abord : pertinence puis score.
rang = {"elevee": 2, "moyenne": 1}
export.sort(key=lambda e: (rang.get(e["pertinence"], 0), e["score_regles"]), reverse=True)

SORTIE.parent.mkdir(exist_ok=True)
SORTIE.write_text(json.dumps(export, ensure_ascii=False, indent=2), encoding="utf-8")
print(f"{len(export)} analyse(s) exportée(s) dans {SORTIE}")