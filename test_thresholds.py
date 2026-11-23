
from scoring.thresholds import classify_priority

# Scores à tester
test_scores = [3, 8, 12, 15, 22, 27]

for score in test_scores:

    result = classify_priority(score)

    print("\n" + "=" * 45)
    print("Score :", f'{result["score"]}/27')
    print("Priorité :", result["priority"].upper())
    print("Intervalle :", result["interval"])
    print("Description :", result["description"])


# Vérification du cas déjà présent dans le rapport
print("\n" + "=" * 45)
print("VERIFICATION INT-2026-001")

result = classify_priority(12)

assert result["priority"] == "surveillance"

print("Score : 12/27")
print("Priorité :", result["priority"])
print("Vérification réussie !")
