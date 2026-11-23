
"""
Classification des priorités des renseignements CTI.

Les seuils sont provisoires et doivent être validés
par l'équipe projet.
"""

PRIORITY_THRESHOLDS = {
    "faible": {
        "min": 1,
        "max": 5,
        "description": "Menace peu pertinente ou impact limité."
    },
    "surveillance": {
        "min": 6,
        "max": 12,
        "description": (
            "Information à surveiller et à approfondir."
        )
    },
    "elevee": {
        "min": 13,
        "max": 18,
        "description": (
            "Menace nécessitant une analyse prioritaire."
        )
    },
    "critique": {
        "min": 19,
        "max": 27,
        "description": (
            "Menace nécessitant une attention immédiate."
        )
    }
}


def classify_priority(score):
    """
    Classe un score CTI dans un niveau de priorité.

    Paramètre :
        score (int) : score compris entre 1 et 27.

    Retour :
        dict : niveau, intervalle et description.
    """

    if isinstance(score, bool) or not isinstance(score, int):
        raise TypeError("Le score doit être un entier.")

    if not 1 <= score <= 27:
        raise ValueError("Le score doit être compris entre 1 et 27.")

    for priority, details in PRIORITY_THRESHOLDS.items():

        if details["min"] <= score <= details["max"]:
            return {
                "priority": priority,
                "score": score,
                "interval": (
                    f'{details["min"]}-{details["max"]}'
                ),
                "description": details["description"]
            }

    raise ValueError("Aucune catégorie ne correspond à ce score.")
