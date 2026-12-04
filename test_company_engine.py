
from scoring.engine import evaluate_company_intelligence


# Un seul renseignement CTI utilisé pour les deux entreprises.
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


# Les mêmes notes de fiabilité et de criticité sont utilisées
# pour isoler l'effet de la pertinence liée au profil.
fiabilite = 2
criticite = 2


profiles = [
    ".\\profiles\\industrial.yaml",
    ".\\profiles\\wavecome.yaml"
]


for profile_path in profiles:

    result = evaluate_company_intelligence(
        intelligence=intelligence,
        profile_path=profile_path,
        fiabilite=fiabilite,
        criticite=criticite
    )

    scoring = result["scoring"]
    assessment = result["assessment"]

    print("\n" + "=" * 55)
    print("ENTREPRISE :", result["company"])
    print("=" * 55)

    print(
        "Pertinence :",
        assessment["pertinence"],
        "/3"
    )

    print("Fiabilité :", fiabilite, "/3")
    print("Criticité :", criticite, "/3")

    print(
        "SCORE FINAL :",
        scoring["total"],
        "/",
        scoring["score_max"]
    )

    print(
        "PRIORITÉ :",
        scoring["priority"]
    )

    print("\nJUSTIFICATION :")
    print(assessment["justification"])
