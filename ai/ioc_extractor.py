
import re
import ipaddress


# Expressions régulières pour reconnaître les différents IOC.
PATTERNS = {
    "url": re.compile(
        r"https?://[^\s<>\"']+",
        re.IGNORECASE
    ),

    "email": re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    ),

    "md5": re.compile(
        r"\b[a-fA-F0-9]{32}\b"
    ),

    "sha1": re.compile(
        r"\b[a-fA-F0-9]{40}\b"
    ),

    "sha256": re.compile(
        r"\b[a-fA-F0-9]{64}\b"
    ),

    "ipv4": re.compile(
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
    ),

    "domain": re.compile(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
        r"[a-zA-Z]{2,}\b"
    )
}


def normalize_defanged_text(text):
    """
    Normalise une copie du texte pour reconnaître les IOC désamorcés.

    Exemples :
    hxxps://example[.]com -> https://example.com
    hxxp://example[.]com  -> http://example.com

    Le texte original du dataset n'est jamais modifié.
    """

    normalized = re.sub(
        r"\bhxxps(?=://)",
        "https",
        text,
        flags=re.IGNORECASE
    )

    normalized = re.sub(
        r"\bhxxp(?=://)",
        "http",
        normalized,
        flags=re.IGNORECASE
    )

    normalized = normalized.replace("[.]", ".")
    normalized = normalized.replace("(.)", ".")

    return normalized


def extract_iocs(text):
    """
    Extrait les indicateurs de compromission (IOC)
    d'un texte de publication.

    Types détectés :
    - URL
    - Email
    - MD5
    - SHA-1
    - SHA-256
    - IPv4
    - Domaine

    Les URL désamorcées sont également reconnues.

    Retourne une liste de dictionnaires :
    [
        {"type": "ipv4", "value": "192.0.2.10"}
    ]
    """

    if not isinstance(text, str):
        raise TypeError(
            "Le texte à analyser doit être une chaîne de caractères."
        )

    # On travaille sur une copie normalisée.
    analysis_text = normalize_defanged_text(text)

    results = []
    seen = set()
    excluded_domain_spans = []

    def add_ioc(ioc_type, value):
        """Ajoute un IOC sans créer de doublon."""

        key = (ioc_type, value.lower())

        if key not in seen:
            seen.add(key)

            results.append({
                "type": ioc_type,
                "value": value
            })

    # 1. Détection des URL.
    for match in PATTERNS["url"].finditer(analysis_text):

        value = match.group(0).rstrip(".,;:!?)]}")

        if value:
            add_ioc("url", value)
            excluded_domain_spans.append(
                (match.start(), match.start() + len(value))
            )

    # 2. Détection des adresses e-mail.
    for match in PATTERNS["email"].finditer(analysis_text):

        add_ioc("email", match.group(0))
        excluded_domain_spans.append(match.span())

    # 3. Détection des empreintes de fichiers.
    for ioc_type in ("md5", "sha1", "sha256"):

        for match in PATTERNS[ioc_type].finditer(analysis_text):

            add_ioc(
                ioc_type,
                match.group(0).lower()
            )

    # 4. Détection des adresses IPv4.
    for match in PATTERNS["ipv4"].finditer(analysis_text):

        value = match.group(0)

        try:
            ipaddress.IPv4Address(value)
            add_ioc("ipv4", value)

        except ipaddress.AddressValueError:
            continue

    # 5. Détection des domaines.
    for match in PATTERNS["domain"].finditer(analysis_text):

        # Évite de compter une URL ou un e-mail
        # une deuxième fois comme un domaine.
        if any(
            start <= match.start() and match.end() <= end
            for start, end in excluded_domain_spans
        ):
            continue

        add_ioc(
            "domain",
            match.group(0).lower()
        )

    return results


if __name__ == "__main__":

    example = """
    Un acteur affirme vendre un accès distant.
    Serveur : 192.0.2.10
    Site : https://login.example.com
    Contact : security@example.org
    Hash : d41d8cd98f00b204e9800998ecf8427e

    URL désamorcée :
    hxxps://aramex[.]qj-track-au[.]com/
    """

    for ioc in extract_iocs(example):
        print(ioc)
