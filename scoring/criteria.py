
"""
Grille de notation du module de scoring CTI.

Chaque critère reçoit une note comprise entre 1 et 3.
La grille est provisoire et devra être validée par l'équipe.
"""

SCORING_CRITERIA = {
    "pertinence": {
        1: (
            "Faible lien avec l'entreprise. "
            "Le renseignement présente peu de correspondances."
        ),
        2: (
            "Lien indirect ou correspondance partielle "
            "avec le profil de l'entreprise."
        ),
        3: (
            "Lien direct avec le secteur, les technologies "
            "ou les actifs de l'entreprise."
        )
    },

    "fiabilite": {
        1: (
            "Source peu fiable ou information non vérifiée."
        ),
        2: (
            "Source crédible, mais information qui nécessite "
            "une confirmation."
        ),
        3: (
            "Source très fiable et information corroborée "
            "par plusieurs éléments."
        )
    },

    "criticite": {
        1: (
            "Impact limité sur l'entreprise."
        ),
        2: (
            "Impact significatif sur certaines activités "
            "ou certains actifs."
        ),
        3: (
            "Impact majeur sur les activités ou les actifs critiques."
        )
    }
}


def get_criterion_description(criterion, rating):
    """
    Retourne la description correspondant à un critère et une note.
    """

    if criterion not in SCORING_CRITERIA:
        raise ValueError(f"Critère inconnu : {criterion}")

    if rating not in (1, 2, 3) or isinstance(rating, bool):
        raise ValueError("La note doit être comprise entre 1 et 3.")

    return SCORING_CRITERIA[criterion][rating]
