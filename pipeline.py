"""Chaîne automatique : réception -> vérification -> scoring -> IA locale.

À placer à la racine du dépôt.
    python pipeline.py --sans-ia      # vérification et scores seulement
    python pipeline.py --max 10       # + 10 analyses Qwen3 (les plus prioritaires)
"""
import argparse
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlparse

from scoring.engine import evaluate_intelligence
from scoring.profile_matcher import load_profile, match_intelligence
from scoring.assessment import assess_relevance

RACINE = Path(__file__).resolve().parent
SORTIE = RACINE / "pipeline_output"
ETAT = SORTIE / "etat.json"
PROFILS = ("industrial", "wavecome")
OBLIGATOIRES = ("id", "source_nom", "source_url", "date_collecte", "resume",
                "cotation_amiraute", "empreinte_sha256", "capture")
# Le texte collecté finit dans un prompt : on isole les tentatives d'injection.
INJECTION = re.compile(
    r"ignore (all |the )?(previous|above) instructions|disregard .{0,30}instructions|"
    r"system prompt|you are now|ignore les instructions|<\|im_start\|>", re.I)


def lire_json(chemin, defaut):
    if not chemin.exists():
        return defaut
    return json.loads(chemin.read_text(encoding="utf-8-sig"))


def ecrire_json(chemin, donnees):
    chemin.parent.mkdir(parents=True, exist_ok=True)
    temp = chemin.with_suffix(".tmp")
    temp.write_text(json.dumps(donnees, ensure_ascii=False, indent=2), encoding="utf-8")
    temp.replace(chemin)


def verifier(f):
    """Retourne la liste des anomalies (vide = fiche acceptée)."""
    manquants = [c for c in OBLIGATOIRES if not f.get(c)]
    if manquants:
        return ["champs manquants : " + ", ".join(manquants)]
    erreurs = []
    if urlparse(f["source_url"]).scheme != "https":
        erreurs.append("source non HTTPS")
    if not re.fullmatch(r"[A-F][1-6]", f["cotation_amiraute"]):
        erreurs.append("cotation invalide")
    # Même calcul que le collecteur : détecte une fiche modifiée après collecte.
    # Deux formats JSON existent : ancien (avec espaces) et nouveau (compact).
    donnees = {"url": f["source_url"], "resume": f["resume"], "iocs": f.get("iocs", []),
               "vulnerabilites": f.get("vulnerabilites", [])}
    empreintes = {
        hashlib.sha256(json.dumps(donnees, ensure_ascii=False, sort_keys=True,
                                  separators=sep).encode("utf-8")).hexdigest()
        for sep in (None, (",", ":"))}
    if f["empreinte_sha256"] not in empreintes:
        erreurs.append("empreinte SHA-256 différente")
    preuve = (RACINE / f["capture"]).resolve()
    if not preuve.is_relative_to(RACINE / "captures") or not preuve.is_file():
        erreurs.append("preuve introuvable")
    elif lire_json(preuve, {}).get("empreinte_sha256") != f["empreinte_sha256"]:
        erreurs.append("preuve incohérente")
    if INJECTION.search(f["resume"]):
        erreurs.append("texte suspect (injection de prompt)")
    return erreurs


def noter(f, profil):
    """Note proposée par règles, à confirmer par un analyste."""
    texte = {"description": f["resume"],
             "keywords": f.get("mots_cles_declencheurs", [])}
    pertinence = assess_relevance(match_intelligence(texte, profil))["pertinence"]
    # Sans corroboration vérifiée, la fiabilité ne dépasse jamais 2.
    fiabilite = 2 if f["cotation_amiraute"][0] in "ABC" else 1
    failles = f.get("vulnerabilites") or re.findall(r"CVE-\d{4}-\d{4,}", f["resume"])
    cvss_critique = re.search(r"CVSS.{0,40}?\b(9\.\d|10\.0)\b", f["resume"])
    if failles and ("rançongiciels : connu" in f["resume"] or cvss_critique):
        criticite = 3
    elif failles or f.get("iocs"):
        criticite = 2
    else:
        criticite = 1
    return evaluate_intelligence(pertinence, fiabilite, criticite)


def controler_ia(record, fiche, score):
    """Garde-fous sur la réponse du modèle."""
    res = record["resultat"]
    connus = [i["valeur"] for i in fiche.get("iocs", [])] + fiche.get("vulnerabilites", [])
    connus += re.findall(r"CVE-\d{4}-\d{4,}", fiche["resume"])  # CVE citées dans le texte
    inventes = [i for i in res.get("indicateurs_recherche", [])
                if not any(i.replace("[.]", ".") in c for c in connus)]
    res["indicateurs_recherche"] = [
        i for i in res.get("indicateurs_recherche", []) if i not in inventes]
    alertes = []
    if inventes:
        alertes.append(f"indicateurs inventés retirés : {inventes}")
    if score["scores"]["pertinence"] == 3 and res.get("pertinence_entreprise") == "faible":
        alertes.append("désaccord : règles 3/3, IA faible")
    if re.search(r"\ba été (utilisé|compromis|intercepté|volé)|\bont été (compromis|volés|interceptés)",
                 res.get("hypothese", ""), re.I):
        alertes.append("l'hypothèse affirme un fait non prouvé")
    record["score_regles"] = score
    record["alertes"] = alertes
    return record


def main():
    args = argparse.ArgumentParser()
    args.add_argument("--sans-ia", action="store_true")
    args.add_argument("--max", type=int, default=10, help="analyses IA par exécution")
    args = args.parse_args()

    etat = lire_json(ETAT, {"analyses": []})
    profils = {n: load_profile(RACINE / "profiles" / f"{n}.yaml") for n in PROFILS}

    # 1. Réception : tous les exports, sans doublon.
    fiches = {}
    for fichier in sorted((RACINE / "exports").glob("collecte_*.json")):
        for f in lire_json(fichier, []):
            fiches[f.get("id")] = f

    # 2. Vérification et 3. scoring.
    rejetees, file_attente = {}, []
    for ident, f in fiches.items():
        erreurs = verifier(f)
        if erreurs:
            rejetees[ident] = erreurs
            continue
        for nom, profil in profils.items():
            score = noter(f, profil)
            file_attente.append((score["total"], f["date_collecte"], ident, nom, score))
    file_attente.sort(key=lambda x: x[:3], reverse=True)

    ecrire_json(SORTIE / "quarantaine.json", rejetees)
    ecrire_json(SORTIE / "scores.json", [
        {"id": i, "profil": n, "score": s["total"], "priorite": s["priority"],
         "notes": s["scores"]} for _, _, i, n, s in file_attente])

    a_analyser = [x for x in file_attente
                  if x[4]["scores"]["pertinence"] >= 2 and f"{x[2]}|{x[3]}" not in etat["analyses"]]
    print(f"Reçues : {len(fiches)} | rejetées : {len(rejetees)} | "
          f"en attente d'IA : {len(a_analyser)}")
    if args.sans_ia:
        return

    # 4. IA locale (réutilise ai/threat_hunting.py).
    from ai.threat_hunting import analyze_publication
    resultats = lire_json(SORTIE / "analyses.json", [])
    for _, _, ident, nom, score in a_analyser[:args.max]:
        try:
            record = analyze_publication(fiches[ident], profils[nom], nom)
            record = controler_ia(record, fiches[ident], score)
        except Exception as erreur:  # la fiche sera retentée à la prochaine exécution
            print(f"{ident} [{nom}] : échec ({erreur})")
            continue
        resultats.append(record)
        etat["analyses"].append(f"{ident}|{nom}")
        ecrire_json(SORTIE / "analyses.json", resultats)
        ecrire_json(ETAT, etat)
        print(f"{ident} [{nom}] : {score['total']}/27, alertes : {record['alertes'] or 'aucune'}")


if __name__ == "__main__":
    main()