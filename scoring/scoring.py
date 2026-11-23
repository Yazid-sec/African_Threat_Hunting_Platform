
def validate_rating(value, criterion_name):
    """
    Vérifie qu'une note est un entier compris entre 1 et 3.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(
            f"La note de {criterion_name} doit être un entier."
        )

    if value not in (1, 2, 3):
        raise ValueError(
            f"La note de {criterion_name} doit être comprise entre 1 et 3."
        )


def calculate_score(pertinence, fiabilite, criticite):
    """
    Calcule le score de priorité d'un renseignement CTI.

    Formule : Pertinence × Fiabilité × Criticité
    Score maximal : 27
    """

    validate_rating(pertinence, "pertinence")
    validate_rating(fiabilite, "fiabilité")
    validate_rating(criticite, "criticité")

    total = pertinence * fiabilite * criticite

    return {
        "pertinence": pertinence,
        "fiabilite": fiabilite,
        "criticite": criticite,
        "score": total,
        "score_max": 27
    }
