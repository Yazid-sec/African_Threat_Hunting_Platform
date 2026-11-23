
from scoring.profile_matcher import load_profile, match_intelligence


# Renseignement CTI fictif pour tester le moteur.
intelligence = {
    "title": "Acces suspect au systeme VPN",
    "description": (
        "Des identifiants VPN d'une entreprise industrielle "
        "auraient ete compromis et revendus sur un forum."
    ),
    "sector": "industrie",
    "technologies": ["VPN"],
    "countries": ["MA"]
}


# Chargement des deux profils.
industrial = load_profile("profiles/industrial.yaml")
wavecome = load_profile("profiles/wavecome.yaml")


# Comparaison du même renseignement avec les deux entreprises.
industrial_result = match_intelligence(
    intelligence,
    industrial
)

wavecome_result = match_intelligence(
    intelligence,
    wavecome
)


# Affichage des résultats.
for result in [industrial_result, wavecome_result]:
    print("\n" + "=" * 50)
    print("ENTREPRISE :", result["company"])
    print("Correspondance :", result["has_match"])
    print("Technologies :")

    for item in result["matched_technologies"]:
        print(
            f"- {item['value']} "
            f"({item['match_type']}) "
            f"| Termes : {item['matched_terms']}"
        )
    print("Pays :", result["matched_countries"])
    print("Correspondance contextuelle :", result["context_match"])
    print("Scénarios :", result["matched_scenarios"])
    print("Justifications :")

    for explanation in result["explanations"]:
        print("-", explanation)
