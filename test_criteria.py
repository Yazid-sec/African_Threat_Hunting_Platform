
from scoring.criteria import get_criterion_description

criteria = ["pertinence", "fiabilite", "criticite"]

for criterion in criteria:
    print(f"\n{criterion.upper()}")

    for rating in range(1, 4):
        description = get_criterion_description(
            criterion,
            rating
        )

        print(f"{rating}/3 : {description}")
