
from scoring.scoring import calculate_score

result = calculate_score(
    pertinence=2,
    fiabilite=2,
    criticite=3
)

print("Résultat du scoring")
print("-------------------")
print("Pertinence :", result["pertinence"])
print("Fiabilité :", result["fiabilite"])
print("Criticité :", result["criticite"])
print("Score :", f'{result["score"]}/{result["score_max"]}')
