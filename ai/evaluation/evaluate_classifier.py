
import json
from pathlib import Path

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support
)

from ai.classifier import classify_publication


# Chemins des fichiers.
PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATASET_PATH = PROJECT_ROOT / "ai" / "datasets" / "publications.jsonl"

RESULTS_PATH = (
    PROJECT_ROOT / "ai" / "evaluation" / "evaluation_results.json"
)

# Catégories connues par le classificateur.
CATEGORIES = [
    "vente_acces",
    "fuite",
    "kit",
    "revendication",
    "inconnu"
]


def load_dataset():
    """
    Charge les publications annotées depuis le fichier JSONL.
    """

    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Dataset introuvable : {DATASET_PATH}"
        )

    publications = []

    with DATASET_PATH.open("r", encoding="utf-8") as file:

        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            try:
                publication = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"Erreur JSON à la ligne {line_number} : {error}"
                ) from error

            if not publication.get("text"):
                raise ValueError(
                    f"Texte manquant à la ligne {line_number}"
                )

            if publication.get("label") not in CATEGORIES:
                raise ValueError(
                    f"Catégorie invalide à la ligne {line_number}"
                )

            publications.append(publication)

    if not publications:
        raise ValueError("Le dataset est vide.")

    return publications


def evaluate_classifier():
    """
    Évalue le classificateur à partir des annotations du dataset.

    Calcule :
    - Accuracy
    - Precision
    - Recall
    - F1-score
    - Matrice de confusion
    - Rapport détaillé par catégorie
    """

    publications = load_dataset()

    y_true = []
    y_pred = []

    # Classification de chaque publication.
    for publication in publications:

        expected = publication["label"]

        prediction = classify_publication(
            publication["text"]
        )

        predicted = prediction["category"]

        y_true.append(expected)
        y_pred.append(predicted)

    # Calcul de l'accuracy.
    accuracy = accuracy_score(y_true, y_pred)

    # Calcul des métriques par catégorie.
    precision, recall, f1, support = (
        precision_recall_fscore_support(
            y_true,
            y_pred,
            labels=CATEGORIES,
            zero_division=0
        )
    )

    # Rapport détaillé.
    report = classification_report(
        y_true,
        y_pred,
        labels=CATEGORIES,
        zero_division=0,
        output_dict=True
    )

    # Matrice de confusion.
    matrix = confusion_matrix(
        y_true,
        y_pred,
        labels=CATEGORIES
    )

    # Construction des résultats.
    metrics = {}

    for index, category in enumerate(CATEGORIES):

        metrics[category] = {
            "precision": round(float(precision[index]), 4),
            "recall": round(float(recall[index]), 4),
            "f1_score": round(float(f1[index]), 4),
            "support": int(support[index])
        }

    results = {
        "dataset": str(DATASET_PATH),
        "total_publications": len(publications),
        "accuracy": round(float(accuracy), 4),
        "metrics_by_category": metrics,
        "macro_average": report["macro avg"],
        "weighted_average": report["weighted avg"],
        "confusion_matrix": {
            "labels": CATEGORIES,
            "values": matrix.tolist()
        }
    }

    # Affichage des résultats.
    print("\n" + "=" * 65)
    print("ÉVALUATION DU CLASSIFICATEUR CTI")
    print("=" * 65)

    print(f"\nNombre de publications : {len(publications)}")
    print(f"Accuracy : {accuracy * 100:.2f} %")

    print("\nMÉTRIQUES PAR CATÉGORIE")
    print("-" * 65)

    for category, values in metrics.items():

        print(f"\nCatégorie : {category}")
        print(f"  Precision : {values['precision']:.2f}")
        print(f"  Recall    : {values['recall']:.2f}")
        print(f"  F1-score  : {values['f1_score']:.2f}")
        print(f"  Support   : {values['support']}")

    print("\nRAPPORT GLOBAL")
    print("-" * 65)

    print(
        classification_report(
            y_true,
            y_pred,
            labels=CATEGORIES,
            zero_division=0
        )
    )

    print("\nMATRICE DE CONFUSION")
    print("-" * 65)

    print("Ordre des catégories :", CATEGORIES)

    for category, row in zip(CATEGORIES, matrix):
        print(f"{category:20} : {row.tolist()}")

    # Sauvegarde des résultats.
    with RESULTS_PATH.open("w", encoding="utf-8") as file:
        json.dump(
            results,
            file,
            ensure_ascii=False,
            indent=4
        )

    print("\nRésultats sauvegardés dans :")
    print(RESULTS_PATH)


if __name__ == "__main__":
    evaluate_classifier()
