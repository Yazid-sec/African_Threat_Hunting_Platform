
"""
Assessment
African Threat Hunting Platform

Rôle :
Proposer une note de pertinence en fonction des correspondances
détectées entre un renseignement CTI et un profil d'entreprise.

Cette version repose sur des règles déterministes.
Elle ne constitue pas encore un modèle d'IA sémantique.
"""


def assess_relevance(match_result):
    """
    Évalue la pertinence d'un renseignement CTI pour une entreprise.

    Paramètre :
        match_result : résultat retourné par match_intelligence()

    Retour :
        Un dictionnaire contenant :
        - pertinence : note comprise entre 1 et 3
        - justification : explication de la note
        - evidence : éléments ayant contribué à l'évaluation
    """

    if not isinstance(match_result, dict):
        raise TypeError(
            "Le résultat de correspondance doit être un dictionnaire."
        )

    matched_technologies = match_result.get(
        "matched_technologies", []
    )

    matched_applications = match_result.get(
        "matched_applications", []
    )

    matched_suppliers = match_result.get(
        "matched_suppliers", []
    )

    matched_sensitive_data = match_result.get(
        "matched_sensitive_data", []
    )

    matched_scenarios = match_result.get(
        "matched_scenarios", []
    )

    sector_match = match_result.get("sector_match", False)

    # Regroupement des correspondances techniques et applicatives.
    technical_matches = (
        matched_technologies + matched_applications
    )

    # Recherche des correspondances exactes.
    exact_technical_matches = [
        item for item in technical_matches
        if item.get("match_type") == "exact"
    ]

    exact_sensitive_matches = [
        item for item in matched_sensitive_data
        if item.get("match_type") == "exact"
    ]

    # Éléments retenus pour expliquer la décision.
    evidence = []

    # Niveau 3 : lien direct et fort avec le profil.
    if exact_technical_matches:
        pertinence = 3
        evidence.append(
            "Correspondance exacte avec une technologie "
            "ou une application de l'entreprise."
        )

    elif matched_scenarios and technical_matches:
        pertinence = 3
        evidence.append(
            "Scénario prioritaire correspondant et "
            "technologie ou application identifiée."
        )

    elif exact_sensitive_matches:
        pertinence = 3
        evidence.append(
            "Correspondance exacte avec une donnée sensible."
        )

    # Niveau 2 : lien indirect ou partiel.
    elif (
        technical_matches
        or matched_scenarios
        or matched_suppliers
        or matched_sensitive_data
        or sector_match
    ):
        pertinence = 2

        if sector_match:
            evidence.append(
                "Correspondance avec le secteur d'activité."
            )

        if technical_matches:
            evidence.append(
                "Correspondance partielle avec une technologie "
                "ou une application."
            )

        if matched_scenarios:
            evidence.append(
                "Correspondance avec un scénario prioritaire."
            )

        if matched_suppliers:
            evidence.append(
                "Correspondance avec un fournisseur."
            )

        if matched_sensitive_data:
            evidence.append(
                "Correspondance avec une donnée sensible."
            )

    # Niveau 1 : aucun lien significatif.
    else:
        pertinence = 1
        evidence.append(
            "Aucune correspondance significative avec le profil."
        )

    # Le pays commun est uniquement un élément de contexte.
    if match_result.get("context_match", False):
        evidence.append(
            "Un pays commun a été identifié, mais cela ne suffit "
            "pas à augmenter la pertinence."
        )

    return {
        "company": match_result.get("company"),
        "pertinence": pertinence,
        "justification": " ".join(evidence),
        "evidence": evidence
    }
