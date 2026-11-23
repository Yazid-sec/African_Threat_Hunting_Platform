
"""
Moteur central de scoring CTI.

Il regroupe :
- La validation des notes.
- Le calcul du score.
- La classification de priorité.
- Les justifications associées aux notes.
"""

from scoring.scoring import calculate_score
from scoring.criteria import get_criterion_description
from scoring.thresholds import classify_priority


def evaluate_intelligence(pertinence, fiabilite, criticite):
    """
    Évalue un renseignement CTI à partir des trois critères.

    Les notes sont fournies par l'analyste ou un autre module.
    Le moteur ne les invente pas et ne les déduit pas automatiquement.
    """

    # 1. Calcul du score
    scoring_result = calculate_score(
        pertinence=pertinence,
        fiabilite=fiabilite,
        criticite=criticite
    )

    # 2. Classification de priorité
    priority_result = classify_priority(
        scoring_result["score"]
    )

    # 3. Récupération des justifications
    explanations = {
        "pertinence": get_criterion_description(
            "pertinence", pertinence
        ),
        "fiabilite": get_criterion_description(
            "fiabilite", fiabilite
        ),
        "criticite": get_criterion_description(
            "criticite", criticite
        )
    }

    # 4. Construction du résultat final
    return {
        "scores": {
            "pertinence": pertinence,
            "fiabilite": fiabilite,
            "criticite": criticite
        },
        "total": scoring_result["score"],
        "score_max": scoring_result["score_max"],
        "priority": priority_result["priority"],
        "priority_description": priority_result["description"],
        "explanations": explanations
    }
