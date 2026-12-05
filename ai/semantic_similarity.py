
import argparse
import json
from pathlib import Path

import yaml
from sentence_transformers import SentenceTransformer, util

from scoring.profile_matcher import match_intelligence
from scoring.assessment import assess_relevance


# =========================================================
# CONFIGURATION
# =========================================================

BASE_DIR = Path(__file__).resolve().parent.parent

PROFILES_DIR = BASE_DIR / "profiles"
DATASET_PATH = BASE_DIR / "ai" / "datasets" / "publications.jsonl"

OUTPUT_DIR = BASE_DIR / "ai" / "evaluation"
OUTPUT_PATH = OUTPUT_DIR / "semantic_similarity_results.json"

MODEL_NAME = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"


# =========================================================
# 1. CORRECTION DES TEXTES MAL ENCODÉS
# =========================================================

def repair_text_encoding(value):
    """
    Corrige certains textes UTF-8 interprétés comme du Latin-1.

    La correction est effectuée en mémoire.
    Le fichier original n'est pas modifié.
    """

    if not isinstance(value, str):
        return value

    markers = ("Ã", "Â")

    if any(marker in value for marker in markers):
        try:
            return value.encode("latin-1").decode("utf-8")
        except (UnicodeEncodeError, UnicodeDecodeError):
            return value

    return value


# =========================================================
# 1.1. IDENTIFICATION DES TYPES DE PUBLICATIONS
# =========================================================

def get_publication_origin(publication):
    """
    Identifie l'origine d'une publication :
    - simulée ;
    - réelle ;
    - non précisée.
    """

    simulated = publication.get("simulated")

    if simulated is True:
        return "simulee"

    if simulated is False:
        return "reelle"

    status = str(publication.get("status", "")).lower()

    if status in ("reel", "réel", "real"):
        return "reelle"

    if status in ("simule", "simulée", "simulated"):
        return "simulee"

    return "non_precisee"


# =========================================================
# 2. CHARGEMENT DU MODELE
# =========================================================

def load_model():

    print("\nChargement du modèle de similarité sémantique...")
    print("Modèle :", MODEL_NAME)

    model = SentenceTransformer(MODEL_NAME)

    print("Modèle chargé avec succès.")

    return model


# =========================================================
# 3. CHARGEMENT DES PROFILS
# =========================================================

def load_profile(profile_path):

    with open(profile_path, "r", encoding="utf-8-sig") as file:
        profile = yaml.safe_load(file)

    if not isinstance(profile, dict):
        raise ValueError(f"Profil invalide : {profile_path}")

    return profile


def list_values(value):

    if value is None:
        return []

    if isinstance(value, list):
        return [repair_text_encoding(str(item)) for item in value]

    return [repair_text_encoding(str(value))]


def build_profile_text(profile):
    """
    Construit une description complète de l'entreprise.
    """

    sections = {
        "Entreprise": profile.get("entreprise"),
        "Secteur": profile.get("secteur"),
        "Sous-secteur": profile.get("sous_secteur"),
        "Pays": profile.get("pays"),
        "Technologies": profile.get("technologies"),
        "Applications": profile.get("applications"),
        "Scénarios prioritaires": profile.get("scenarios_prioritaires"),
        "Données sensibles": profile.get("donnees_sensibles_simulees"),
        "Fournisseurs": profile.get("fournisseurs"),
    }

    parts = []

    for section, value in sections.items():

        values = list_values(value)

        if values:
            parts.append(
                f"{section} : {', '.join(values)}"
            )

    return ". ".join(parts)


def load_all_profiles():

    profiles = []

    for profile_path in sorted(PROFILES_DIR.glob("*.yaml")):

        profile = load_profile(profile_path)

        profiles.append({
            "path": str(profile_path),
            "data": profile,
            "text": build_profile_text(profile)
        })

    if not profiles:
        raise ValueError("Aucun profil YAML trouvé.")

    return profiles


# =========================================================
# 4. CHARGEMENT DES PUBLICATIONS
# =========================================================

def load_publications():

    publications = []

    with open(DATASET_PATH, "r", encoding="utf-8-sig") as file:

        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            try:
                publication = json.loads(line)

            except json.JSONDecodeError as error:
                raise ValueError(
                    f"JSON invalide ligne {line_number} : {error}"
                )

            if not isinstance(publication, dict):
                continue

            if publication.get("text"):

                publication["text"] = repair_text_encoding(
                    publication["text"]
                )

                publications.append(publication)

    return publications


# =========================================================
# 5. ADAPTATION AU FORMAT DU PROFILE MATCHER
# =========================================================

def publication_to_intelligence(publication):
    """
    Transforme une publication JSONL en dictionnaire
    compatible avec match_intelligence().
    """

    entities = publication.get("entities") or {}

    if not isinstance(entities, dict):
        entities = {}

    sectors = list_values(entities.get("sectors"))
    technologies = list_values(entities.get("technologies"))

    countries = list_values(
        entities.get("countries") or publication.get("countries")
    )

    return {
        "title": repair_text_encoding(
            publication.get("title", "")
        ),
        "description": publication.get("text", ""),
        "sector": sectors[0] if sectors else "",
        "technologies": technologies,
        "applications": list_values(
            entities.get("applications")
        ),
        "keywords": list_values(
            entities.get("keywords")
        ),
        "countries": countries
    }


# =========================================================
# 6. SIMILARITE SEMANTIQUE
# =========================================================

def calculate_similarities(
    model,
    publication_text,
    profile_embeddings
):

    publication_embedding = model.encode(
        publication_text,
        convert_to_tensor=True,
        normalize_embeddings=True
    )

    similarities = util.cos_sim(
        publication_embedding,
        profile_embeddings
    )[0]

    return similarities.tolist()


def interpret_similarity(score):

    if score >= 0.60:
        return "Similarité élevée"

    if score >= 0.40:
        return "Similarité modérée"

    return "Similarité faible"


def estimate_ai_relevance(score):
    """
    Estimation expérimentale de pertinence à partir
    des seuils provisoires du module BF-15.

    Cette estimation n'est pas une note d'analyste.
    """

    if score >= 0.60:
        return 3

    if score >= 0.40:
        return 2

    return 1


# =========================================================
# 7. EVALUATION DE L'ANALYSTE
# =========================================================

def evaluate_analyst(intelligence, profile):

    matches = match_intelligence(
        intelligence,
        profile
    )

    assessment = assess_relevance(matches)

    return {
        "pertinence": assessment["pertinence"],
        "justification": assessment["justification"],
        "evidence": assessment["evidence"],
        "matches": matches
    }


# =========================================================
# 8. COMPARAISON IA / ANALYSTE
# =========================================================

def compare_publication(
    model,
    publication,
    profiles,
    profile_embeddings
):

    intelligence = publication_to_intelligence(publication)

    similarities = calculate_similarities(
        model,
        publication["text"],
        profile_embeddings
    )

    results = []

    for index, profile_entry in enumerate(profiles):

        profile = profile_entry["data"]

        similarity = float(similarities[index])

        ai_relevance = estimate_ai_relevance(similarity)

        analyst_result = evaluate_analyst(
            intelligence,
            profile
        )

        analyst_relevance = analyst_result["pertinence"]

        difference = abs(
            ai_relevance - analyst_relevance
        )

        results.append({

            "entreprise": profile.get("entreprise"),

            "similarite_ia": round(similarity, 4),

            "interpretation_ia": interpret_similarity(
                similarity
            ),

            "pertinence_ia_estimee": ai_relevance,

            "pertinence_analyste": analyst_relevance,

            "ecart": difference,

            "concordance_indicative": (
                ai_relevance == analyst_relevance
            ),

            "justification_analyste": (
                analyst_result["justification"]
            ),

            "evidence_analyste": (
                analyst_result["evidence"]
            ),

            "correspondances": analyst_result["matches"]

        })

    return results


# =========================================================
# 9. ANALYSE DU DATASET COMPLET
# =========================================================

def analyze_dataset(publications, profiles, model):

    print("\nPréparation des profils d'entreprise...")

    profile_texts = [
        profile_entry["text"]
        for profile_entry in profiles
    ]

    profile_embeddings = model.encode(
        profile_texts,
        convert_to_tensor=True,
        normalize_embeddings=True,
        show_progress_bar=False
    )

    all_results = []

    for number, publication in enumerate(publications, start=1):

        publication_id = publication.get("id", "INCONNU")

        print("\n" + "=" * 65)
        print(f"PUBLICATION : {publication_id}")
        print("=" * 65)

        print("Texte :", publication["text"])

        results = compare_publication(
            model,
            publication,
            profiles,
            profile_embeddings
        )

        # Informations communes à cette publication.
        publication_metadata = {
            "origine": get_publication_origin(publication),
            "statut_publication": publication.get("status"),
            "type_publication": publication.get("type"),
            "label_present": publication.get("label") is not None,
            "publication_id": publication_id,
            "label": publication.get("label"),
            "simulated": publication.get("simulated"),
            "texte": publication.get("text", ""),
        }

        for result in results:

            print("\nEntreprise :", result["entreprise"])

            print(
                "Similarité IA :",
                result["similarite_ia"]
            )

            print(
                "Pertinence IA estimée :",
                result["pertinence_ia_estimee"],
                "/ 3"
            )

            print(
                "Pertinence analyste :",
                result["pertinence_analyste"],
                "/ 3"
            )

            print(
                "Écart :",
                result["ecart"]
            )

            print(
                "Concordance indicative :",
                "OUI" if result["concordance_indicative"] else "NON"
            )

            print(
                "Justification :",
                result["justification_analyste"]
            )

            # On conserve les métadonnées ET la comparaison.
            all_results.append({
                **publication_metadata,
                **result
            })

    return all_results


# =========================================================
# 10. STATISTIQUES DESCRIPTIVES PAR ENTREPRISE
# =========================================================

def calculate_statistics(results):

    statistics = {}

    companies = sorted({
        result["entreprise"]
        for result in results
        if result.get("entreprise") is not None
    })

    for company in companies:

        company_results = [
            result
            for result in results
            if result.get("entreprise") == company
        ]

        total = len(company_results)

        agreements = sum(
            result["concordance_indicative"]
            for result in company_results
        )

        average_similarity = (
            sum(
                result["similarite_ia"]
                for result in company_results
            ) / total
            if total else 0
        )

        statistics[company] = {

            "publications_analysees": total,

            "concordances_indicatives": agreements,

            "divergences_indicatives": total - agreements,

            "taux_concordance_indicatif": round(
                agreements / total,
                4
            ) if total else 0,

            "similarite_moyenne": round(
                average_similarity,
                4
            )

        }

    return statistics


# =========================================================
# 10.1. STATISTIQUES PAR ORIGINE DES PUBLICATIONS
# =========================================================

def calculate_origin_statistics(results):
    """
    Sépare les publications réelles, simulées et non précisées.

    Une publication peut être comparée à plusieurs entreprises.
    On utilise donc publication_id pour ne compter chaque
    publication qu'une seule fois dans ces statistiques.
    """

    unique_publications = {}

    for result in results:

        publication_id = result.get("publication_id")

        if publication_id is None:
            continue

        # Une seule entrée par publication.
        if publication_id not in unique_publications:
            unique_publications[publication_id] = {
                "origine": result.get("origine", "non_precisee"),
                "label_present": result.get("label_present", False)
            }

    statistics = {}

    for origin in ("reelle", "simulee", "non_precisee"):

        publications = [
            publication
            for publication in unique_publications.values()
            if publication["origine"] == origin
        ]

        annotated = [
            publication
            for publication in publications
            if publication["label_present"] is True
        ]

        unannotated = [
            publication
            for publication in publications
            if publication["label_present"] is False
        ]

        statistics[origin] = {
            "total": len(publications),
            "annotees": len(annotated),
            "non_annotees": len(unannotated),
        }

    return statistics


# =========================================================
# 11. EXPORT JSON
# =========================================================

def export_results(results, statistics, origin_statistics):

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    output = {

        "module": "BF-15",

        "description": (
            "Comparaison entre la similarité sémantique "
            "et la pertinence évaluée par les règles analyste."
        ),

        "model": MODEL_NAME,

        "thresholds": {
            "faible": "< 0.40",
            "moderee": "0.40 à 0.5999",
            "elevee": ">= 0.60"
        },

        "methodology_note": (
            "Les seuils et la conversion en pertinence IA "
            "sont expérimentaux et doivent être validés "
            "sur un jeu de données annoté. "
            "La référence analyste correspond à une évaluation "
            "par règles déterministes et non à une annotation "
            "effectuée par un analyste humain."
        ),

        "statistics": statistics,

        "origin_statistics": origin_statistics,

        "results": results

    }

    with open(
        OUTPUT_PATH,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            output,
            file,
            ensure_ascii=False,
            indent=4
        )

    print("\nRésultats exportés :", OUTPUT_PATH)


# =========================================================
# 12. EXECUTION PRINCIPALE
# =========================================================

def main():

    parser = argparse.ArgumentParser(
        description="Module BF-15 : comparaison IA / analyste"
    )

    parser.add_argument(
        "--id",
        help="Analyser uniquement une publication précise."
    )

    args = parser.parse_args()

    print("=" * 65)
    print("MODULE BF-15 - COMPARAISON IA / ANALYSTE")
    print("=" * 65)

    publications = load_publications()

    if args.id:

        publications = [
            publication
            for publication in publications
            if publication.get("id") == args.id
        ]

        if not publications:
            raise ValueError(
                f"Publication introuvable : {args.id}"
            )

    profiles = load_all_profiles()

    print("\nPublications :", len(publications))
    print("Profils :", len(profiles))

    model = load_model()

    results = analyze_dataset(
        publications,
        profiles,
        model
    )

    statistics = calculate_statistics(results)

    origin_statistics = calculate_origin_statistics(results)

    print("\n" + "=" * 65)
    print("STATISTIQUES BF-15 PAR ENTREPRISE")
    print("=" * 65)

    for company, stats in statistics.items():

        print("\nEntreprise :", company)

        print(
            "Publications analysées :",
            stats["publications_analysees"]
        )

        print(
            "Concordances indicatives :",
            stats["concordances_indicatives"]
        )

        print(
            "Divergences indicatives :",
            stats["divergences_indicatives"]
        )

        print(
            "Taux de concordance indicatif :",
            f"{stats['taux_concordance_indicatif'] * 100:.2f}%"
        )

    print("\n" + "=" * 65)
    print("STATISTIQUES BF-15 PAR ORIGINE")
    print("=" * 65)

    for origin, stats in origin_statistics.items():

        print(f"\nOrigine : {origin}")

        print("Total :", stats["total"])
        print("Annotées :", stats["annotees"])
        print("Non annotées :", stats["non_annotees"])

    export_results(
        results,
        statistics,
        origin_statistics
    )


if __name__ == "__main__":
    main()
