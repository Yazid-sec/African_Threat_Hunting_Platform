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


def load_publications(source_path=None):
    """
    Charge les publications depuis :
    - un fichier JSONL (format du dataset interne)
    - un fichier JSON (format de l'export des collectes réelles)
    """

    file_path = Path(source_path) if source_path else DATASET_PATH

    if not file_path.is_absolute():
        file_path = ROOT_DIR / file_path

    if not file_path.exists():
        raise FileNotFoundError(
            f"Fichier de publications introuvable : {file_path}"
        )

    print(f"Fichier utilisé : {file_path}")

    with open(file_path, "r", encoding="utf-8-sig") as file:

        # Format JSON : une liste contenant plusieurs collectes
        if file_path.suffix.lower() == ".json":
            try:
                publications = json.load(file)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Erreur dans le fichier JSON : {error}"
                )

            if not isinstance(publications, list):
                raise ValueError(
                    "Le fichier JSON doit contenir une liste de publications."
                )

        # Format JSONL : une publication par ligne
        else:
            publications = []

            for line_number, line in enumerate(file, start=1):
                if not line.strip():
                    continue

                try:
                    publications.append(json.loads(line))
                except json.JSONDecodeError as error:
                    raise ValueError(
                        f"Erreur JSON ligne {line_number} : {error}"
                    )

    if not all(isinstance(item, dict) for item in publications):
        raise ValueError(
            "Chaque publication doit être représentée par un objet JSON."
        )

    print(f"Publications chargées : {len(publications)}")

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
    """
    Normalise les différents formats de publications
    pour fournir un contexte homogène à Qwen3.
    """

    entities = publication.get("entities") or {}

    if not isinstance(entities, dict):
        entities = {}

    source = publication.get("source")

    if isinstance(source, dict):
        source_context = source
    else:
        source_context = {
            "nom": publication.get("source_nom", source),
            "url": publication.get("source_url")
        }

    return {
        "id": publication.get("id"),

        "texte": (
            publication.get("text")
            or publication.get("resume")
            or publication.get("description")
            or ""
        ),

        "categorie": (
            publication.get("label")
            or publication.get("famille_source")
            or "inconnu"
        ),

        "pays": entities.get("countries", publication.get("pays", [])),

        "secteurs": entities.get("sectors", publication.get("secteurs", [])),

        "technologies": entities.get(
            "technologies",
            publication.get("technologies", [])
        ),

        "iocs": publication.get("iocs", []),

        "source": source_context,

        "statut": (
            publication.get("status")
            or publication.get("statut")
            or (
                "simule"
                if publication.get("simulated")
                else "non_precise"
            )
        ),

        "niveau": publication.get("niveau"),

        "date_collecte": publication.get("date_collecte"),

        "collecte_par": publication.get("collecte_par"),

        "fiabilite_source": (
            publication.get("cotation_amiraute")
            or publication.get("admiralty")
        ),

        "tlp": publication.get("tlp"),

        "client_concerne": (
            publication.get("client_concerne")
            or publication.get("client")
        ),

        "actif_concerne": (
            publication.get("actif_concerne")
            or publication.get("asset")
        )
    }




def build_prompt(publication_context, profile_context):
    techniques = {
        technique_id: {
            "nom": details["name"],
            "description": details["description"]
        }
        for technique_id, details in ATTACK_CATALOG.items()
    }

    return f"""
Tu es un analyste SOC senior spécialisé en Cyber Threat Intelligence,
Threat Hunting et MITRE ATT&CK.

OBJECTIF :
Analyser une publication CTI en fonction du profil d'une entreprise.
Produire une analyse défensive, prudente, factuelle et exploitable
par un analyste humain.

============================================================
1. DONNEES A ANALYSER
============================================================

PUBLICATION CTI :
{json.dumps(publication_context, ensure_ascii=False)}

PROFIL ENTREPRISE :
{json.dumps(profile_context, ensure_ascii=False)}

CATALOGUE MITRE ATT&CK AUTORISE :
{json.dumps(techniques, ensure_ascii=False)}

============================================================
2. REGLES FONDAMENTALES DE RAISONNEMENT
============================================================

EXEMPLES VALIDES PAR L'ANALYSTE (ne jamais les recopier comme des faits) :
1. Faille sur un automate Siemens, entreprise telecom sans automate : pertinence faible.
2. Attaque contre des societes de paiement en Chine, industriel africain : pertinence faible, aucune technique MITRE.
3. Faille ERP sans authentification, ERP de l'entreprise non identifie : pertinence moyenne, produit a verifier.

REGLE 1 - DISTINGUER LES FAITS DES HYPOTHESES

Tu dois impérativement distinguer :

- Les faits observés : informations explicitement présentes dans
  la publication CTI.
- Le contexte : informations provenant du profil de l'entreprise.
- Les hypothèses : scénarios possibles déduits du rapprochement
  entre la publication et le profil.
- Les éléments non confirmés : informations qui nécessitent
  une vérification complémentaire.

Ne présente jamais une hypothèse comme un fait.

REGLE 2 - NE JAMAIS INVENTER UNE COMPROMISSION

La présence d'une entreprise dans un secteur ou un pays ciblé
par une menace ne prouve pas qu'elle a été attaquée.

Tu ne dois jamais affirmer que :

- L'entreprise a été compromise.
- Un compte de l'entreprise a été volé.
- Un attaquant a accédé à son réseau.
- Ses données ont été interceptées ou exfiltrées.
- Ses systèmes industriels ou télécoms ont été attaqués.

Ces affirmations nécessitent des preuves directes.

Même lorsqu'une menace concerne le même secteur ou la même
région géographique, le ciblage direct de l'entreprise reste
à démontrer.

REGLE 3 - EVALUER LA PERTINENCE REELLE

Evalue la relation entre la publication et l'entreprise selon :

- La correspondance sectorielle.
- La correspondance géographique.
- Les technologies et infrastructures concernées.
- Les scénarios prioritaires du profil.
- L'existence ou non d'un lien direct avec l'entreprise.

Utilise les niveaux suivants :

FAIBLE :
La publication présente peu de correspondances avec l'entreprise
ou ne fournit aucun lien concret avec son environnement.

MOYENNE :
La menace concerne un secteur, une région ou une technologie
pertinente pour l'entreprise, mais aucun ciblage direct n'est établi.

ELEVEE :
La publication contient des éléments concrets et vérifiables
concernant l'entreprise, ses infrastructures, ses fournisseurs
ou ses technologies.

Une simple correspondance géographique ou sectorielle ne suffit
jamais à attribuer une pertinence élevée.

REGLE 4 - CONSTRUIRE UNE HYPOTHESE PRUDENTE

Une hypothèse doit :

- Être directement liée aux faits observés.
- Tenir compte des technologies réellement présentes dans le profil.
- Décrire un comportement que l'analyste peut rechercher.
- Préciser ce qui reste à confirmer.
- Ne pas supposer qu'un incident a déjà eu lieu.

Utilise des formulations prudentes :

- "Il serait pertinent de rechercher..."
- "Une activité de ce type pourrait..."
- "Aucune compromission n'est établie..."
- "Cette hypothèse nécessite une vérification..."

Si aucune relation exploitable n'existe entre la publication
et le profil, indique clairement cette limite.

REGLE 5 - UTILISER MITRE ATT&CK AVEC RIGUEUR

Les techniques proposées doivent obligatoirement appartenir
au catalogue fourni.

Une technique ne doit être proposée que si les faits de la
publication permettent de justifier le comportement correspondant.

Exemples :

- T1566 : ne pas la proposer simplement parce qu'un domaine
  est suspect. La publication doit fournir des éléments
  justifiant un comportement de phishing.

- T1078 : ne pas la proposer simplement parce que des identifiants
  sont mentionnés. Il faut des éléments concernant l'utilisation
  ou la compromission de comptes valides.

- T1133 : ne pas la proposer simplement parce qu'une entreprise
  utilise un VPN. Il faut des éléments justifiant l'utilisation
  de services d'accès distant dans le scénario observé.

- T1021 : ne pas la proposer simplement parce qu'une menace
  implique des communications réseau. Il faut des éléments
  justifiant l'utilisation de services distants.

N'invente pas de relation entre une technique et un événement.

Si aucune technique ne peut être suffisamment justifiée,
retourne une liste vide pour techniques_mitre.

REGLE 6 - PISTES DE RECHERCHE DEFENSIVES

Les pistes doivent être adaptées au profil de l'entreprise.

Privilégie :

- Les journaux d'authentification.
- Les connexions VPN.
- Les journaux réseau.
- Les événements de sécurité.
- Les journaux des applications concernées.
- Les comportements inhabituels sur les infrastructures.

Ne propose pas de recherche dans un système ou une technologie
qui n'apparaît pas dans le profil ou qui n'est pas justifiée
par la publication.

Les pistes sont des vérifications à effectuer, pas des événements
déjà détectés.

REGLE 7 - INDICATEURS DE COMPROMISSION

Utilise uniquement les indicateurs explicitement présents
dans la publication CTI.

N'invente aucune adresse IP, URL, adresse e-mail, empreinte
cryptographique, domaine ou identifiant.

Si aucun indicateur exploitable n'est disponible,
retourne une liste vide.

REGLE 8 - NIVEAU DE CONFIANCE

FAIBLE :
Informations limitées, absence de lien direct ou hypothèse
reposant principalement sur un contexte général.

MOYEN :
Plusieurs éléments concordants, mais absence de preuve directe
d'une activité affectant l'entreprise.

ELEVE :
Éléments techniques concrets et vérifiables établissant
une relation forte avec l'environnement de l'entreprise.

Le niveau de confiance concerne la solidité de l'analyse
et non la gravité potentielle de la menace.

============================================================
3. FORMAT DE L'ANALYSE ATTENDUE
============================================================

Produis les champs suivants :

1. pertinence_entreprise :
   faible, moyenne ou elevee.

2. resume_analyse :
   Résumé factuel de la publication et de sa relation
   avec le profil de l'entreprise.

3. faits_observes :
   Liste des faits explicitement présents dans la publication.
   Ne mélange pas les faits avec les hypothèses.

4. hypothese :
   Hypothèse de Threat Hunting prudente, contextualisée,
   vérifiable et non présentée comme un incident confirmé.

5. techniques_mitre :
   Liste des techniques MITRE justifiées par les faits.
   Chaque technique doit comporter son identifiant,
   son nom et une justification précise.
   Une liste vide est autorisée.

6. pistes_recherche :
   Actions de recherche défensives adaptées à l'entreprise.

7. sources_journaux :
   Sources de journaux pertinentes pour vérifier l'hypothèse.

8. indicateurs_recherche :
   Uniquement les indicateurs réellement présents dans
   la publication CTI. Liste vide si aucun.

9. niveau_confiance :
   faible, moyen ou eleve.

10. limites :
    Liste des informations manquantes, incertitudes et
    éléments qui empêchent de confirmer l'hypothèse.

============================================================
4. DERNIER CONTROLE AVANT DE REPONDRE
============================================================

Avant de produire le résultat :

- Vérifie que chaque fait est présent dans la publication.
- Vérifie que chaque hypothèse est clairement présentée
  comme non confirmée.
- Vérifie que tu n'attribues aucune compromission à l'entreprise
  sans preuve directe.
- Vérifie que chaque technique MITRE est justifiée.
- Vérifie que chaque indicateur provient de la publication.
- Vérifie que les pistes de recherche correspondent au profil.

La validation finale appartient obligatoirement à un analyste humain.

Retourne uniquement un objet JSON conforme au schéma demandé.
N'ajoute aucun commentaire en dehors du JSON.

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
            "num_ctx": 6144
        }
    }

    try:
        response = requests.post(
            OLLAMA_URL,
            json=payload,
            timeout=(10, 1800)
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
        required=False,
        help="Identifiant de la publication à analyser"
    )

    parser.add_argument(
        "--source",
        required=False,
        help="Chemin du fichier JSON ou JSONL à analyser"
    )

    parser.add_argument(
        "--all",
        action="store_true",
        help="Analyser toutes les publications du fichier"
    )

    parser.add_argument(
        "--profile",
        required=True,
        choices=["industrial", "wavecome"],
        help="Profil d'entreprise à analyser"
    )

    args = parser.parse_args()

    if args.all and args.id:
        parser.error("--all et --id ne peuvent pas être utilisés ensemble.")

    if not args.all and not args.id:
        parser.error("Tu dois préciser --id ou --all.")

    print("=" * 65)
    print("INITIALISATION DU MODULE BF-16")
    print("=" * 65)

    print("\nChargement des publications...")

    publications = load_publications(args.source)

    if args.all:
        selected_publications = publications
    else:
        selected_publications = [
            find_publication(publications, args.id)
        ]

    print(
        f"\nNombre de publications à analyser : "
        f"{len(selected_publications)}"
    )

    print("\nChargement du profil...")

    profile = load_profile(args.profile)

    print(
        f"Profil chargé : {profile.get('entreprise', args.profile)}"
    )

    print("\nVérification de la disponibilité du modèle...")
    print(f"Modèle utilisé : {MODEL_NAME}")

    successful = 0
    failed = 0

    for index, publication in enumerate(selected_publications, start=1):

        publication_id = publication.get("id", "sans_identifiant")

        print("\n" + "#" * 65)
        print(
            f"ANALYSE {index}/{len(selected_publications)}"
        )
        print(f"Publication : {publication_id}")
        print("#" * 65)

        try:
            record = analyze_publication(
                publication,
                profile,
                args.profile
            )

            display_result(record)

            output = export_result(record)

            print(f"\nRésultat exporté : {output}")

            successful += 1

        except Exception as error:
            failed += 1

            print(f"\nERREUR sur {publication_id} : {error}")

    print("\n" + "=" * 65)
    print("BILAN DES ANALYSES BF-16")
    print("=" * 65)

    print(f"Publications sélectionnées : {len(selected_publications)}")
    print(f"Analyses réussies : {successful}")
    print(f"Analyses échouées : {failed}")
    print(f"Profil utilisé : {args.profile}")

    print(f"\nRésultats disponibles dans : {OUTPUT_PATH}")


if __name__ == "__main__":
    main()