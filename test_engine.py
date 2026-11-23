
from scoring.engine import evaluate_intelligence

result = evaluate_intelligence(
    pertinence=2,
    fiabilite=2,
    criticite=3
)

print("\n========== EVALUATION CTI ==========")

print("\nNOTES")
for criterion, rating in result["scores"].items():
    print(f"- {criterion} : {rating}/3")

print("\nJUSTIFICATIONS")
for criterion, explanation in result["explanations"].items():
    print(f"- {criterion} : {explanation}")

print("\nRESULTAT FINAL")
print(f"Score : {result['total']}/{result['score_max']}")
print(f"Priorité : {result['priority'].upper()}")
print(f"Description : {result['priority_description']}")
