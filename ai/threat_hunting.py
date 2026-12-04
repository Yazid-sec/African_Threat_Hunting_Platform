
import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path

import requests
import yaml


# ============================================================
# CONFIGURATION
# ============================================================

ROOT_DIR = Path(__file__).resolve().parent.parent

DATASET_PATH = ROOT_DIR / "ai" / "datasets" / "publications.jsonl"
PROFILES_DIR = ROOT_DIR / "profiles"

OUTPUT_PATH = (
    ROOT_DIR / "ai" / "evaluation" / "threat_hunting_results.json"
)

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = "qwen3:4b"


# ============================================================
# CATALOGUE MITRE ATT&CK RESTREINT
# Les techniques proposées par le modèle doivent appartenir
# à ce catalogue pour être conservées automatiquement.
# ============================================================

ATTACK_CATALOG = {
    "T1078": {
        "name": "Valid Accounts",
        "description": "Utilisation de comptes valides pour accéder à un système."
    },
    "T1133": {
        "name": "External Remote Services",
        "description": "Utilisation de services d'accès distant exposés."
    },
    "T1021": {
        "name": "Remote Services",
        "description": "Utilisation de services distants pour accéder à d'autres systèmes."
    },
    "T1110": {
        "name": "Brute Force",
        "description": "Tentatives répétées pour deviner des identifiants."
    },
    "T1566": {
        "name": "Phishing",
        "description": "Utilisation de messages frauduleux pour compromettre une cible."
    },
    "T1486": {
        "name": "Data Encrypted for Impact",
        "description": "Chiffrement de données pour perturber les opérations."
    },
    "T1041": {
        "name": "Exfiltration Over C2 Channel",
        "description": "Exfiltration de données via un canal de commande et contrôle."
    }
}


# ============================================================
# CHARGEMENT DES DONNEES
# ============================================================

def load_publications():
    publications = []

    with open(DATASET_PATH, "r", encoding="utf-8-sig") as file:
        for line_number, line in enumerate(file, start=1):
            if not line.strip():
                continue

            try:
                publications.append(json.loads(line))
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Erreur JSON ligne {line_number} : {error}"
                )

    return publications


def load_profile(profile_name):
    profile_path = PROFILES_DIR / f"{profile_name}.yaml"

    if not profile_path.exists():
        raise FileNotFoundError(
            f"Profil introuvable : {profile_path}"
        )

    with open(profile_path, "r", encoding="utf-8-sig") as file:
        profile = yaml.safe_load(file)

    if not isinstance(profile, dict):
        raise ValueError("Le fichier YAML ne contient pas un profil valide.")

    return profile


def find_publication(publications, publication_id):
    for publication in publications:
        if publication.get("id") == publication_id:
            return publication

    raise ValueError(
        f"Publication introuvable : {publication_id}"
    )


# ============================================================
# PREPARATION DU CONTEXTE
# ============================================================

def build_profile_context(profile):
    fields = [
        "entreprise",
        "secteur",
        "sous_secteur",
        "pays",
        "technologies",
        "applications",
        "fournisseurs",
        "donnees_sensibles_simulees",
        "scenarios_prioritaires"
    ]

    context = {}

    for field in fields:
        if field in profile:
            context[field] = profile[field]

    return context


def build_publication_context(publication):
    return {
        "id": publication.get("id"),
        "texte": publication.get("text", ""),
        "categorie": publication.get("label", "inconnu"),
        "pays": publication.get("entities", {}).get("countries", []),
        "secteurs": publication.get("entities", {}).get("sectors", []),
        "technologies": publication.get("entities", {}).get("technologies", []),
        "iocs": publication.get("iocs", []),
        "source": publication.get("source"),
        "statut": publication.get(
            "status",
            "simule" if publication.get("simulated") else "non_precise"
        )
    }


def build_prompt(publication_context, profile_context):
    techniques = {
        technique_id: details["name"]
        for technique_id, details in ATTACK_CATALOG.items()
    }

    return f"""
Tu es un analyste SOC senior spécialisé en Threat Intelligence et Threat Hunting.

OBJECTIF :
Produire une analyse de sécurité pour l'entreprise décrite dans le profil.
Tu dois analyser la publication CTI et proposer une hypothèse de recherche
défensive, concrète et vérifiable.

PUBLICATION CTI :
{json.dumps(publication_context, ensure_ascii=False)}

PROFIL ENTREPRISE :
{json.dumps(profile_context, ensure_ascii=False)}

TECHNIQUES MITRE AUTORISÉES :
{json.dumps(techniques, ensure_ascii=False)}

INSTRUCTIONS :
- Analyse la relation entre la publication et les technologies de l'entreprise.
- Ne recopie jamais la publication comme réponse.
- Sépare les faits observés des hypothèses.
- Une offre de vente d'identifiants ne prouve pas qu'un compte a été compromis ou utilisé.
- Ne présente aucune attaque comme confirmée.
- Les techniques MITRE doivent être choisies exclusivement dans le catalogue.
- Si une technique n'est pas suffisamment justifiée, ne la propose pas.
- Les pistes de recherche doivent être défensives et non destructives.
- N'invente ni adresse IP, ni compte, ni événement, ni incident.
- La validation humaine reste obligatoire.

PRODUIS UNE ANALYSE COMPLÈTE :
1. Pertinence de la publication pour cette entreprise.
2. Résumé de la menace.
3. Faits explicitement observés.
4. Hypothèse de Threat Hunting vérifiable.
5. Techniques MITRE pertinentes et justification.
6. Événements et comportements à rechercher.
7. Journaux à examiner.
8. Indicateurs à vérifier.
9. Niveau de confiance.
10. Limites de l'analyse.

Retourne uniquement le résultat JSON demandé. Ne retourne pas les données
d'entrée, ne les résume pas à leur place.
 /no_think
"""


# ============================================================
# COMMUNICATION AVEC OLLAMA
# ============================================================


def ask_ollama(prompt):

    output_schema = {
        "type": "object",
        "properties": {
            "pertinence_entreprise": {
                "type": "string",
                "enum": ["faible", "moyenne", "elevee"]
            },
            "resume_analyse": {
                "type": "string"
            },
            "faits_observes": {
                "type": "array",
                "items": {"type": "string"}
            },
            "hypothese": {
                "type": "string"
            },
            "techniques_mitre": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string"},
                        "nom": {"type": "string"},
                        "justification": {"type": "string"}
                    },
                    "required": ["id", "nom", "justification"],
                    "additionalProperties": False
                }
            },
            "pistes_recherche": {
                "type": "array",
                "items": {"type": "string"}
            },
            "sources_journaux": {
                "type": "array",
                "items": {"type": "string"}
            },
            "indicateurs_recherche": {
                "type": "array",
                "items": {"type": "string"}
            },
            "niveau_confiance": {
                "type": "string",
                "enum": ["faible", "moyen", "eleve"]
            },
            "limites": {
                "type": "array",
                "items": {"type": "string"}
            }
        },
        "required": [
            "pertinence_entreprise",
            "resume_analyse",
            "faits_observes",
            "hypothese",
            "techniques_mitre",
            "pistes_recherche",
            "sources_journaux",
            "indicateurs_recherche",
            "niveau_confiance",
            "limites"
        ],
        "additionalProperties": False
    }

    payload = {
        "model": MODEL_NAME,
        "prompt": prompt,
        "think": False,
        "stream": False,
        "format": output_schema,
        "options": {
            "temperature": 0.1,
            "num_predict": 1200,
            "num_ctx": 4096
        }
    }

    try:
        response = requests.post(
            OLLAMA_URL,
            json=payload,
            timeout=(10, 600)
        )

        response.raise_for_status()

    except requests.exceptions.ConnectionError:
        raise RuntimeError(
            "Impossible de joindre Ollama. Vérifie qu'Ollama est lancé."
        )

    except requests.exceptions.Timeout:
        raise RuntimeError(
            "Le modèle met trop de temps à répondre."
        )

    except requests.exceptions.RequestException as error:
        raise RuntimeError(f"Erreur API Ollama : {error}")

    response_data = response.json()

    content = response_data.get("response", "").strip()

    if not content:
        raise ValueError(
            "Réponse vide de Qwen3. "
            f"Fin de génération : {response_data.get('done_reason')}"
        )

    try:
        result = json.loads(content)

    except json.JSONDecodeError as error:
        raise ValueError(
            f"Qwen3 n'a pas produit un JSON valide : {error}"
        )

    if not isinstance(result, dict):
        raise ValueError(
            "La réponse de Qwen3 doit être un objet JSON."
        )

    required_fields = [
        "pertinence_entreprise",
        "resume_analyse",
        "faits_observes",
        "hypothese",
        "techniques_mitre",
        "pistes_recherche",
        "sources_journaux",
        "indicateurs_recherche",
        "niveau_confiance",
        "limites"
    ]

    missing_fields = [
        field for field in required_fields
        if field not in result
    ]

    if missing_fields:
        raise ValueError(
            "Champs manquants dans la réponse de Qwen3 : "
            + ", ".join(missing_fields)
        )

    return result

# ============================================================
# VALIDATION DES TECHNIQUES MITRE
# ============================================================

def validate_techniques(proposed_techniques):
    validated = []
    rejected = []

    if not isinstance(proposed_techniques, list):
        return validated, rejected

    for technique in proposed_techniques:
        if isinstance(technique, str):
            technique_id = technique
            justification = ""
        elif isinstance(technique, dict):
            technique_id = technique.get("id", "")
            justification = technique.get("justification", "")
        else:
            continue

        technique_id = technique_id.strip().upper()

        if technique_id in ATTACK_CATALOG:
            validated.append({
                "id": technique_id,
                "nom": ATTACK_CATALOG[technique_id]["name"],
                "justification": justification
            })
        else:
            rejected.append(technique_id)

    return validated, rejected


# ============================================================
# ANALYSE BF-16
# ============================================================

def analyze_publication(publication, profile, profile_name):
    publication_context = build_publication_context(publication)
    profile_context = build_profile_context(profile)

    prompt = build_prompt(
        publication_context,
        profile_context
    )

    print("\nInterrogation de Qwen3 4B...")
    result = ask_ollama(prompt)

    if not isinstance(result, dict):
        raise ValueError("Le résultat du modèle doit être un objet JSON.")

    techniques, rejected = validate_techniques(
        result.get("techniques_mitre", [])
    )

    result["techniques_mitre"] = techniques
    result["techniques_rejetees"] = rejected

    result_record = {
        "publication_id": publication.get("id"),
        "entreprise": profile.get("entreprise", profile_name),
        "modele": MODEL_NAME,
        "date_analyse": datetime.now(timezone.utc).isoformat(),
        "statut_validation": "en_attente",
        "validation_analyste": None,
        "resultat": result
    }

    return result_record


# ============================================================
# EXPORT DES RESULTATS
# ============================================================

def export_result(new_result):
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    if OUTPUT_PATH.exists():
        with open(OUTPUT_PATH, "r", encoding="utf-8") as file:
            try:
                data = json.load(file)
            except json.JSONDecodeError:
                data = {"results": []}
    else:
        data = {"results": []}

    if not isinstance(data, dict):
        data = {"results": []}

    results = data.get("results", [])

    if not isinstance(results, list):
        results = []

    # Remplacer une ancienne analyse du même couple publication/profil.
    results = [
        item for item in results
        if not (
            item.get("publication_id") == new_result["publication_id"]
            and item.get("entreprise") == new_result["entreprise"]
        )
    ]

    results.append(new_result)

    data["module"] = "BF-16"
    data["description"] = (
        "Génération locale d'hypothèses de Threat Hunting "
        "avec validation humaine obligatoire."
    )
    data["results"] = results

    with open(OUTPUT_PATH, "w", encoding="utf-8") as file:
        json.dump(data, file, ensure_ascii=False, indent=4)

    return OUTPUT_PATH


# ============================================================
# AFFICHAGE
# ============================================================

def display_result(record):
    result = record["resultat"]

    print("\n" + "=" * 65)
    print("MODULE BF-16 - GENERATION D'HYPOTHESES DE THREAT HUNTING")
    print("=" * 65)

    print(f"Publication : {record['publication_id']}")
    print(f"Entreprise : {record['entreprise']}")
    print(f"Modèle : {record['modele']}")

    print("\nRESUME :")
    print(result.get("resume_analyse", "Non fourni"))

    print("\nPERTINENCE :")
    print(result.get("pertinence_entreprise", "Non précisée"))

    print("\nHYPOTHESE DE THREAT HUNTING :")
    print(result.get("hypothese", "Non fournie"))

    print("\nTECHNIQUES MITRE ATT&CK :")
    for technique in result.get("techniques_mitre", []):
        print(
            f"- {technique['id']} : {technique['nom']}"
        )
        print(f"  Justification : {technique['justification']}")

    if result.get("techniques_rejetees"):
        print("\nTECHNIQUES NON RECONNUES ET REJETEES :")
        for technique in result["techniques_rejetees"]:
            print(f"- {technique}")

    print("\nPISTES DE RECHERCHE :")
    for item in result.get("pistes_recherche", []):
        print(f"- {item}")

    print("\nSOURCES DE JOURNAUX :")
    for item in result.get("sources_journaux", []):
        print(f"- {item}")

    print("\nNIVEAU DE CONFIANCE :")
    print(result.get("niveau_confiance", "Non précisé"))

    print("\nLIMITES :")
    for item in result.get("limites", []):
        print(f"- {item}")

    print("\nVALIDATION ANALYSTE : EN ATTENTE")
    print("=" * 65)


# ============================================================
# POINT D'ENTREE
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="BF-16 - Threat Hunting assisté par IA locale"
    )

    parser.add_argument(
        "--id",
        required=True,
        help="Identifiant de la publication, exemple PUB-001"
    )

    parser.add_argument(
        "--profile",
        required=True,
        choices=["industrial", "wavecome"],
        help="Profil d'entreprise à analyser"
    )

    args = parser.parse_args()

    print("=" * 65)
    print("INITIALISATION DU MODULE BF-16")
    print("=" * 65)

    print("\nChargement du dataset...")
    publications = load_publications()

    publication = find_publication(
        publications,
        args.id
    )

    print(f"Publication trouvée : {args.id}")

    print("\nChargement du profil...")
    profile = load_profile(args.profile)

    print(
        f"Profil chargé : {profile.get('entreprise', args.profile)}"
    )

    print("\nVérification de la disponibilité du modèle...")
    print(f"Modèle utilisé : {MODEL_NAME}")

    record = analyze_publication(
        publication,
        profile,
        args.profile
    )

    display_result(record)

    output = export_result(record)

    print(f"\nRésultat exporté : {output}")


if __name__ == "__main__":
    main()
