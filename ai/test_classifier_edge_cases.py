
from ai.classifier import classify_publication


TEST_CASES = [
    {
        "id": "TEST-001",
        "text": "Un acteur propose à la vente des accès VPN compromis.",
        "expected": "vente_acces"
    },
    {
        "id": "TEST-002",
        "text": "Une base de données contenant des informations clients a été divulguée.",
        "expected": "fuite"
    },
    {
        "id": "TEST-003",
        "text": "Un kit de phishing imite le portail de connexion d'une banque.",
        "expected": "kit"
    },
    {
        "id": "TEST-004",
        "text": "Le groupe affirme avoir perturbé les opérations d'un opérateur.",
        "expected": "revendication"
    },
    {
        "id": "TEST-005", 
        "text": "Un groupe revendique une attaque et met en vente les données volées.", 
        "expected": "revendication"
    },
    {
        "id": "TEST-006",
        "text": "Une entreprise annonce une nouvelle politique de cybersécurité.",
        "expected": "inconnu"
    },
    {
        "id": "TEST-007",
        "text": "Des comptes d'administration sont proposés sur un forum.",
        "expected": "vente_acces"
    },
    {
        "id": "TEST-008",
        "text": "Des documents confidentiels d'une organisation circulent sur un forum.",
        "expected": "fuite"
    }
]


def main():
    print("\n" + "=" * 65)
    print("TESTS DE ROBUSTESSE DU CLASSIFICATEUR")
    print("=" * 65)

    total = len(TEST_CASES)
    correct = 0

    for test in TEST_CASES:
        result = classify_publication(test["text"])

        predicted = result["category"]
        expected = test["expected"]

        is_correct = predicted == expected

        if is_correct:
            correct += 1

        print("\n" + "-" * 65)
        print("ID :", test["id"])
        print("Texte :", test["text"])
        print("Catégorie attendue :", expected)
        print("Catégorie prédite :", predicted)
        print("Statut :", result["status"])
        print("Scores :", result["scores"])
        print("Indices :", result["evidence"])
        print("Résultat :", "RÉUSSI" if is_correct else "ÉCHEC")

    print("\n" + "=" * 65)
    print("BILAN DES TESTS")
    print("=" * 65)
    print(f"Tests réussis : {correct}/{total}")
    print(f"Tests échoués : {total - correct}/{total}")
    print(f"Taux de réussite : {correct / total * 100:.2f} %")


if __name__ == "__main__":
    main()