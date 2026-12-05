
import json
from pathlib import Path

from ai.classifier import classify_publication
from ai.ioc_extractor import extract_iocs


# Chemin du dataset.
DATASET_PATH = Path("ai/datasets/publications.jsonl")


def analyze_dataset():
    """
    Analyse toutes les publications du dataset.

    Pour chaque publication :
    - prédit sa catégorie ;
    - extrait ses IOC ;
    - compare la prédiction au label si celui-ci existe.

    Les publications sans label sont analysées, mais ne sont
    pas utilisées dans le calcul de l'accuracy.
    """

    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Dataset introuvable : {DATASET_PATH}"
        )

    publications = []

    # 1. Lecture du fichier JSONL.
    with DATASET_PATH.open("r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            try:
                publication = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Erreur JSON à la ligne {line_number} : {error}"
                )

            publications.append(publication)

    if not publications:
        raise ValueError("Le dataset ne contient aucune publication.")

    # Compteurs de l'analyse.
    analyzed_publications = 0

    # Compteurs réservés à l'évaluation.
    correct_predictions = 0
    total_predictions = 0

    print("\n" + "=" * 70)
    print("ANALYSE DU DATASET CTI - DONNÉES SIMULÉES ET RÉELLES")
    print("=" * 70)

    print(f"\nPublications chargées : {len(publications)}")

    # 2. Analyse de chaque publication.
    for publication in publications:

        publication_id = publication.get("id", "ID inconnu")
        text = publication.get("text", "")
        expected_category = publication.get("label")

        if not isinstance(text, str) or not text.strip():
            print(
                f"\nPublication ignorée : {publication_id} "
                "(texte vide)"
            )
            continue

        # 2.1 Classification automatique.
        classification = classify_publication(text)
        predicted_category = classification["category"]

        # 2.2 Extraction automatique des IOC.
        extracted_iocs = extract_iocs(text)

        analyzed_publications += 1

        # 2.3 Évaluation uniquement si un label existe.
        has_reference = (
            isinstance(expected_category, str)
            and bool(expected_category.strip())
        )

        if has_reference:
            is_correct = predicted_category == expected_category
            total_predictions += 1

            if is_correct:
                correct_predictions += 1
        else:
            is_correct = None

        # 3. Affichage des résultats.
        print("\n" + "-" * 70)
        print(f"IDENTIFIANT : {publication_id}")
        print(f"TYPE : {publication.get('type', 'Non précisé')}")
        print(f"STATUT : {publication.get('status', 'Non précisé')}")
        print(f"TEXTE : {text}")

        if has_reference:
            print(f"CATÉGORIE ATTENDUE : {expected_category}")
            print(f"CATÉGORIE PRÉDITE : {predicted_category}")
            print(
                "PRÉDICTION CORRECTE : "
                + ("OUI" if is_correct else "NON")
            )
        else:
            print("CATÉGORIE ATTENDUE : Non annotée")
            print(f"CATÉGORIE PRÉDITE : {predicted_category}")
            print("ÉVALUATION : NON ÉVALUÉE (label absent)")

        print(f"STATUT CLASSIFICATEUR : {classification['status']}")

        print("\nSCORES :")
        for category, score in classification["scores"].items():
            print(f"  {category} : {score}")

        print("\nIOC EXTRAITS :")

        if extracted_iocs:
            for ioc in extracted_iocs:
                print(f"  {ioc['type']} : {ioc['value']}")
        else:
            print("  Aucun IOC détecté.")

        print("\nINDICES DE CLASSIFICATION :")
        print(classification["evidence"])

    # 4. Bilan global.
    print("\n" + "=" * 70)
    print("BILAN GLOBAL")
    print("=" * 70)

    print(f"Publications dans le dataset : {len(publications)}")
    print(f"Publications analysées : {analyzed_publications}")
    print(
        f"Publications évaluables (avec label) : "
        f"{total_predictions}"
    )
    print(
        f"Publications non annotées : "
        f"{analyzed_publications - total_predictions}"
    )

    if total_predictions > 0:
        accuracy = (correct_predictions / total_predictions) * 100

        print(f"Prédictions correctes : {correct_predictions}")
        print(
            f"Prédictions incorrectes : "
            f"{total_predictions - correct_predictions}"
        )
        print(f"Exactitude (accuracy) : {accuracy:.2f} %")
    else:
        print("\nAccuracy non calculable : aucun label de référence.")

    print("=" * 70)


if __name__ == "__main__":
    analyze_dataset()
