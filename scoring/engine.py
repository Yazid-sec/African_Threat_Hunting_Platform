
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
from scoring.profile_matcher import load_profile, match_intelligence
from scoring.assessment import assess_relevance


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



def evaluate_company_intelligence(
    intelligence,
    profile_path,
    fiabilite,
    criticite
):
    """
    Évalue un renseignement CTI pour une entreprise donnée.

    Étapes :
    1. Chargement du profil de l'entreprise.
    2. Détection des correspondances avec le renseignement.
    3. Évaluation de la pertinence selon le profil.
    4. Calcul du score global sur 27.

    La fiabilité et la criticité sont fournies séparément.
    """

    # 1. Charger le profil de l'entreprise.
    profile = load_profile(profile_path)

    # 2. Détecter les correspondances.
    matches = match_intelligence(
        intelligence,
        profile
    )

    # 3. Évaluer la pertinence selon le profil.
    assessment = assess_relevance(matches)

    pertinence = assessment["pertinence"]

    # 4. Calculer le score global.
    scoring_result = evaluate_intelligence(
        pertinence=pertinence,
        fiabilite=fiabilite,
        criticite=criticite
    )

    # 5. Regrouper les résultats.
    return {
        "company": profile.get("entreprise"),
        "assessment": assessment,
        "matches": matches,
        "scoring": scoring_result
    }

