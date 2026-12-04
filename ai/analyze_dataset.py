
import json
from pathlib import Path

from ai.classifier import classify_publication
from ai.ioc_extractor import extract_iocs


# Chemin du dataset annoté.
DATASET_PATH = Path("ai/datasets/publications.jsonl")


def analyze_dataset():
    """
    Analyse toutes les publications du dataset.

    Pour chaque publication :
    - prédit sa catégorie ;
    - extrait ses IOC ;
    - compare la prédiction avec la catégorie annotée.
    """

    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Dataset introuvable : {DATASET_PATH}"
        )

    publications = []

    # Lecture du fichier JSONL.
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

    correct_predictions = 0
    total_predictions = 0

    print("\n" + "=" * 65)
    print("ANALYSE DU DATASET CTI")
    print("=" * 65)

    for publication in publications:

        publication_id = publication.get("id", "ID inconnu")
        text = publication.get("text", "")
        expected_category = publication.get("label")

        if not isinstance(text, str) or not text.strip():
            print(f"\nPublication ignorée : {publication_id} (texte vide)")
            continue

        if not expected_category:
            print(f"\nPublication ignorée : {publication_id} (label absent)")
            continue

        # 1. Classification automatique.
        classification = classify_publication(text)

        predicted_category = classification["category"]

        # 2. Extraction automatique des IOC.
        extracted_iocs = extract_iocs(text)

        # 3. Comparaison avec la catégorie annotée.
        is_correct = predicted_category == expected_category

        total_predictions += 1

        if is_correct:
            correct_predictions += 1

        print("\n" + "-" * 65)
        print(f"IDENTIFIANT : {publication_id}")
        print(f"TEXTE : {text}")
        print(f"CATÉGORIE ATTENDUE : {expected_category}")
        print(f"CATÉGORIE PRÉDITE : {predicted_category}")
        print(f"STATUT : {classification['status']}")
        print(f"PRÉDICTION CORRECTE : {'OUI' if is_correct else 'NON'}")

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

    # 4. Résumé global.
    if total_predictions == 0:
        raise ValueError("Aucune publication exploitable dans le dataset.")

    accuracy = (correct_predictions / total_predictions) * 100

    print("\n" + "=" * 65)
    print("BILAN GLOBAL")
    print("=" * 65)

    print(f"Publications analysées : {total_predictions}")
    print(f"Prédictions correctes : {correct_predictions}")
    print(f"Prédictions incorrectes : {total_predictions - correct_predictions}")
    print(f"Exactitude (accuracy) : {accuracy:.2f} %")


if __name__ == "__main__":
    analyze_dataset()
