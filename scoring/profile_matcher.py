
"""
Profile Matcher
African Threat Hunting Platform

Rôle :
Comparer un renseignement CTI avec le profil YAML d'une entreprise.

Cette première version utilise des règles déterministes.
Elle ne constitue pas encore le modèle IA.
"""

from pathlib import Path
import re
import unicodedata

import yaml


# Mots fréquents à ignorer lors de la comparaison des scénarios.
STOPWORDS = {
    "de", "du", "des", "la", "le", "les", "un", "une", "et",
    "ou", "aux", "au", "en", "dans", "sur", "par", "pour",
    "a", "à", "d", "l", "potentiellement", "non", "vers",
    "the", "a", "an", "and", "or", "of", "to", "in", "on",
    "with", "for", "from", "by", "is", "are", "was", "were",
    "suspect", "suspects",     "reseau", "acces", "distant", "identifiants"
}


def normalize(value):
    """
    Normalise un texte pour faciliter les comparaisons :
    - minuscules ;
    - suppression des accents ;
    - remplacement de la ponctuation par des espaces ;
    - suppression des espaces multiples.
    """
    if not isinstance(value, str):
        return ""

    value = value.lower().strip()

    value = unicodedata.normalize("NFKD", value)
    value = "".join(
        char for char in value
        if not unicodedata.combining(char)
    )

    value = re.sub(r"[^a-z0-9]+", " ", value)

    return " ".join(value.split())


def load_profile(profile_path):
    """
    Charge un profil d'entreprise depuis un fichier YAML.

    Exemple :
        profile = load_profile("profiles/industrial.yaml")
    """
    path = Path(profile_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Profil introuvable : {path}"
        )

    with path.open("r", encoding="utf-8") as file:
        profile = yaml.safe_load(file)

    if not isinstance(profile, dict):
        raise ValueError(
            "Le fichier YAML doit contenir un objet valide."
        )

    required_fields = [
        "entreprise",
        "secteur",
        "pays",
        "applications",
        "technologies",
        "scenarios_prioritaires"
    ]

    missing_fields = [
        field for field in required_fields
        if field not in profile
    ]

    if missing_fields:
        raise ValueError(
            f"Champs obligatoires manquants : {missing_fields}"
        )

    return profile


def get_intelligence_text(intelligence):
    """
    Construit le texte utilisé pour rechercher des correspondances.

    Les champs facultatifs sont acceptés.
    """
    text_fields = [
        "title",
        "description",
        "sector",
        "threat_type"
    ]

    parts = []

    for field in text_fields:
        value = intelligence.get(field, "")
        if isinstance(value, str):
            parts.append(value)

    list_fields = [
        "technologies",
        "applications",
        "keywords"
    ]

    for field in list_fields:
        values = intelligence.get(field, [])

        if isinstance(values, list):
            parts.extend(
                value for value in values
                if isinstance(value, str)
            )

    return normalize(" ".join(parts))



def find_profile_matches(profile_values, intelligence_text):
    """
    Recherche les correspondances entre les éléments du profil
    et le texte d'un renseignement CTI.

    Trois situations sont distinguées :
    - exact : l'expression complète est présente ;
    - partial : certains mots significatifs correspondent ;
    - aucune correspondance : l'élément n'est pas retourné.

    Une correspondance partielle ne prouve pas que toute
    la technologie ou l'application est concernée.
    """
    matches = []

    intelligence_words = set(intelligence_text.split())

    if not isinstance(profile_values, list):
        return matches

    for value in profile_values:
        normalized_value = normalize(value)

        if not normalized_value:
            continue

        profile_words = {
            word
            for word in normalized_value.split()
            if word not in STOPWORDS and len(word) > 1
        }

        # Correspondance exacte de l'expression complète.
        if f" {normalized_value} " in f" {intelligence_text} ":
            matches.append({
                "value": value,
                "match_type": "exact",
                "matched_terms": sorted(profile_words)
            })
            continue

        # Correspondance partielle entre les mots significatifs.
        common_words = profile_words & intelligence_words

        if common_words:
            matches.append({
                "value": value,
                "match_type": "partial",
                "matched_terms": sorted(common_words)
            })

    return matches


def match_scenarios(scenarios, intelligence_text):
    """
    Recherche des scénarios présentant au moins deux mots
    significatifs communs avec le renseignement CTI.

    Cette méthode est heuristique : elle ne comprend pas
    encore le sens d'une phrase.
    """
    matches = []

    intelligence_words = set(intelligence_text.split())

    for scenario in scenarios:
        scenario_words = {
            word
            for word in normalize(scenario).split()
            if word not in STOPWORDS and len(word) > 2
        }

        common_words = scenario_words & intelligence_words

        if len(common_words) >= 2:
            matches.append({
                "scenario": scenario,
                "matched_terms": sorted(common_words)
            })

    return matches


def match_intelligence(intelligence, profile):
    """
    Compare un renseignement CTI avec un profil d'entreprise.

    Paramètres :
        intelligence : dictionnaire décrivant un renseignement CTI
        profile      : dictionnaire chargé depuis le YAML

    Retour :
        dictionnaire contenant les correspondances détectées.
    """
    if not isinstance(intelligence, dict):
        raise TypeError(
            "Le renseignement CTI doit être un dictionnaire."
        )

    if not isinstance(profile, dict):
        raise TypeError(
            "Le profil d'entreprise doit être un dictionnaire."
        )

    intelligence_text = get_intelligence_text(intelligence)

    # Correspondances avec les technologies et applications.
    matched_technologies = find_profile_matches(
        profile.get("technologies", []),
        intelligence_text
    )

    matched_applications = find_profile_matches(
        profile.get("applications", []),
        intelligence_text
    )

    matched_suppliers = find_profile_matches(
        profile.get("fournisseurs", []),
        intelligence_text
    )

    sensitive_data_values = profile.get(
        "donnees_sensibles_simulees",
        profile.get("donnees_sensibles", [])
    )

    matched_sensitive_data = find_profile_matches(
        sensitive_data_values,
        intelligence_text
    )

    # Les pays sont comparés à une liste explicite.
    intelligence_countries = intelligence.get("countries", [])

    if not isinstance(intelligence_countries, list):
        intelligence_countries = []

    profile_countries = profile.get("pays", [])

    matched_countries = sorted(
        set(profile_countries) & set(intelligence_countries)
    )

    # Correspondance du secteur : champ CTI explicite.
    intelligence_sector = normalize(
        intelligence.get("sector", "")
    )
    profile_sector = normalize(profile.get("secteur", ""))

    sector_match = (
        bool(intelligence_sector)
        and (
            intelligence_sector == profile_sector
            or intelligence_sector in profile_sector
            or profile_sector in intelligence_sector
        )
    )

    # Correspondances avec les scénarios prioritaires.
    matched_scenarios = match_scenarios(
        profile.get("scenarios_prioritaires", []),
        intelligence_text
    )

    
    # Construction des justifications.
    explanations = []

    if sector_match:
        explanations.append(
            f"Secteur correspondant : {profile.get('secteur')}."
        )

    if matched_countries:
        explanations.append(
            "Pays communs : " + ", ".join(matched_countries) + "."
        )

    def describe_matches(label, matches):
        """
        Transforme les correspondances structurées en explications lisibles.
        """
        for item in matches:
            value = item["value"]
            match_type = item["match_type"]
            terms = ", ".join(item["matched_terms"])

            explanations.append(
                f"{label} : {value} "
                f"(correspondance {match_type}, termes : {terms})."
            )

    describe_matches("Technologie identifiée", matched_technologies)
    describe_matches("Application identifiée", matched_applications)
    describe_matches("Fournisseur identifié", matched_suppliers)
    describe_matches("Donnée sensible identifiée", matched_sensitive_data)

    if matched_scenarios:
        explanations.append(
            "Scénarios prioritaires présentant des termes communs : "
            + ", ".join(
                item["scenario"] for item in matched_scenarios
            ) + "."
        )

    has_match = any([
        sector_match,
        matched_technologies,
        matched_applications,
        matched_suppliers,
        matched_sensitive_data,
        matched_scenarios
    ])

    context_match = bool(matched_countries)

    return {
        "company": profile.get("entreprise"),
        "has_match": bool(has_match),
        "sector_match": sector_match,
        "matched_countries": matched_countries,
        "matched_technologies": matched_technologies,
        "matched_applications": matched_applications,
        "matched_suppliers": matched_suppliers,
        "matched_sensitive_data": matched_sensitive_data,
        "matched_scenarios": matched_scenarios,
        "explanations": explanations,
        "context_match": context_match
    }
