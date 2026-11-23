
from scoring.profile_matcher import (
    load_profile,
    match_intelligence
)

from scoring.assessment import assess_relevance

# Même renseignement CTI pour les deux entreprises.
intelligence = {
    "title": "Vente d'identifiants VPN compromis",
    "description": (
        "Un groupe cybercriminel affirme vendre des identifiants "
        "VPN potentiellement compromis et permettant un accès "
        "distant à un réseau d'entreprise."
    ),
    "sector": "",
    "threat_type": "vente d'accès",
    "countries": ["MA"],
    "technologies": [],
    "applications": [],
    "keywords": [
        "identifiants",
        "VPN",
        "compromis",
        "accès distant"
    ]
}

profiles = [
    ".\\profiles\\industrial.yaml",
    ".\\profiles\\wavecome.yaml"
]

for profile_path in profiles:

    # 1. Chargement du profil de l'entreprise.
    profile = load_profile(profile_path)

    # 2. Recherche des correspondances.
    matches = match_intelligence(
        intelligence,
        profile
    )

    # 3. Évaluation de la pertinence.
    assessment = assess_relevance(matches)

    print("\n" + "=" * 55)
    print("ENTREPRISE :", assessment["company"])
    print("=" * 55)

    print("Pertinence :", assessment["pertinence"], "/3")

    print("\nJUSTIFICATION :")
    print(assessment["justification"])

    print("\nCORRESPONDANCES DÉTECTÉES :")

    print(
        "Technologies :",
        matches["matched_technologies"]
    )

    print(
        "Applications :",
        matches["matched_applications"]
    )

    print(
        "Scénarios :",
        matches["matched_scenarios"]
    )

    print(
        "Pays communs :",
        matches["matched_countries"]
    )
