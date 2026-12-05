
import re
import unicodedata


# Mots et expressions caractéristiques de chaque catégorie.
# Les poids permettent de donner plus d'importance
# aux expressions les plus représentatives.


KEYWORDS = {
    "vente_acces": {
        "identifiants": 2,
        "vpn": 2,
        "rdp": 2,
        "acces distant": 3,
        "vente d'acces": 3,
        "vendre un acces": 3,
        "acces compromis": 3,
        "serveur": 1,
        "compromis": 1,
        "proposer un acces": 3,
        "met en vente": 3,
        "mise en vente": 3,
        "propose a la vente": 3,
        "comptes d'administration": 3,
        "comptes administrateur": 3,
        "identifiants de connexion": 3,
        "proposes sur un forum": 2,
        "comptes compromis": 3,
    },

    "fuite": {
        "fuite": 3,
        "divulgation": 3,
        "donnees volees": 3,
        "base de donnees": 2,
        "fichiers internes": 2,
        "donnees clients": 2,
        "publie des donnees": 3,
        "divulgue": 3,
        "divulguee": 3,
        "divulguees": 3,
        "extrait de base": 3,
        "documents confidentiels": 3,
        "fichiers confidentiels": 3,
        "donnees exposees": 3,
        "informations confidentielles": 2,
        "circulent sur un forum": 2,
        "documents internes": 2,
    },

    "kit": {
        "kit": 3,
        "fausse page de connexion": 3,
        "page de connexion": 1,
        "outil de phishing": 3,
        "kit de phishing": 5,
        "kit fictif de phishing": 5,
    },

    "phishing": {
        "phishing": 3,
        "hameconnage": 3,
        "url de hameconnage": 4,
        "url de phishing": 4,
        "site de phishing": 4,
        "site frauduleux": 3,
        "page frauduleuse": 3,
        "lien malveillant": 3,
        "url malveillante": 3,
    },

    "revendication": {
        "revendique": 3,
        "revendication": 3,
        "revendique une attaque": 4,
        "attaque contre": 1,
        "affirme avoir": 2,
        "groupe affirme": 2,
        "perturbe ses operations": 2,
    }
}


def normalize(text):
    """
    Normalise un texte :
    - minuscules ;
    - suppression des accents ;
    - espaces normalisés.
    """

    text = text.lower()

    text = unicodedata.normalize("NFD", text)
    text = "".join(
        char for char in text
        if unicodedata.category(char) != "Mn"
    )

    text = re.sub(r"\s+", " ", text)

    return text.strip()


def classify_publication(text):
    """
    Classe une publication CTI selon son contenu.

    Retourne :
    - la catégorie prédite ;
    - les scores par catégorie ;
    - les mots-clés détectés ;
    - le statut de classification.
    """

    if not isinstance(text, str):
        raise TypeError("Le texte doit être une chaîne de caractères.")

    normalized_text = normalize(text)

    scores = {}
    evidence = {}

    # Calcul du score pour chaque catégorie.
    for category, keywords in KEYWORDS.items():

        scores[category] = 0
        evidence[category] = []

        for keyword, weight in keywords.items():

            normalized_keyword = normalize(keyword)

            # Recherche de l'expression dans le texte.
            pattern = (
                r"(?<!\w)"
                + re.escape(normalized_keyword)
                + r"(?!\w)"
            )

            if re.search(pattern, normalized_text):
                scores[category] += weight
                evidence[category].append(keyword)

    # Recherche du meilleur score.
    max_score = max(scores.values())

    # Aucun mot-clé reconnu.
    if max_score == 0:
        return {
            "category": "inconnu",
            "scores": scores,
            "evidence": [],
            "status": "non_classe"
        }

    # Recherche des catégories ayant le score maximal.
    best_categories = [
        category
        for category, score in scores.items()
        if score == max_score
    ]

    # En cas d'égalité, on évite une décision arbitraire.
    if len(best_categories) > 1:
        return {
            "category": "inconnu",
            "scores": scores,
            "evidence": [
                {
                    "category": category,
                    "keywords": evidence[category]
                }
                for category in best_categories
            ],
            "status": "ambigu"
        }

    predicted_category = best_categories[0]

    return {
        "category": predicted_category,
        "scores": scores,
        "evidence": evidence[predicted_category],
        "status": "classe"
    }


if __name__ == "__main__":

    examples = [
        "Un vendeur propose des identifiants VPN compromis.",

        "Un acteur affirme avoir divulgué des fichiers internes.",

        "Un vendeur propose un kit de phishing.",

        "Le groupe RedDune revendique une attaque contre une entreprise.",

        "Une publication parle de cybersécurité sans autre précision."
    ]

    for index, example in enumerate(examples, start=1):

        result = classify_publication(example)

        print("\n" + "=" * 55)
        print(f"PUBLICATION {index}")
        print("=" * 55)

        print("Texte :", example)
        print("Catégorie :", result["category"])
        print("Statut :", result["status"])
        print("Scores :", result["scores"])
        print("Indices :", result["evidence"])
