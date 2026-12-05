
import json
import shutil
from pathlib import Path
from datetime import datetime


# ============================================================
# CONFIGURATION
# ============================================================

ROOT_DIR = Path(__file__).resolve().parent.parent

DATASET_PATH = ROOT_DIR / "ai" / "datasets" / "publications.jsonl"


# ============================================================
# LES 9 COLLECTES RÉELLES DE YAZID
# ============================================================

REAL_COLLECTIONS = [
    {
        "id": "INT-CTI-20261204-001",
        "statut": "RÉEL",
        "niveau": "secteur",
        "famille_source": "flux_cti",
        "source_nom": "OpenPhish Community Feed",
        "source_url": "https://www.openphish.com/feed.txt",
        "capture": "captures/openphish-20261204.png",
        "date_collecte": "2026-12-04T10:34:42",
        "collecte_par": "Yazid KABRE",
        "resume": (
            "URL de hameçonnage signalée par le flux public : "
            "hxxps://aramex[.]qj-track-au[.]com/ "
            "(hors filtre Afrique : aucun domaine africain "
            "dans le flux aujourd'hui)"
        ),
        "client_concerne": None,
        "actif_concerne": None,
        "iocs": [
            {
                "type": "url",
                "valeur": "https://aramex.qj-track-au.com/"
            }
        ],
        "cotation_amiraute": "C2",
        "tlp": "TLP:CLEAR",
        "score": None,
        "hypothese_liee": None
    },
    {
        "id": "INT-CTI-20261204-002",
        "statut": "RÉEL",
        "niveau": "secteur",
        "famille_source": "flux_cti",
        "source_nom": "OpenPhish Community Feed",
        "source_url": "https://www.openphish.com/feed.txt",
        "capture": "captures/openphish-20261204.png",
        "date_collecte": "2026-12-04T10:34:42",
        "collecte_par": "Yazid KABRE",
        "resume": (
            "URL de hameçonnage signalée par le flux public : "
            "hxxp://aramex[.]qg-track-au[.]com/ "
            "(hors filtre Afrique : aucun domaine africain "
            "dans le flux aujourd'hui)"
        ),
        "client_concerne": None,
        "actif_concerne": None,
        "iocs": [
            {
                "type": "url",
                "valeur": "http://aramex.qg-track-au.com/"
            }
        ],
        "cotation_amiraute": "C2",
        "tlp": "TLP:CLEAR",
        "score": None,
        "hypothese_liee": None
    },
    {
        "id": "INT-INST-20261204-001",
        "statut": "RÉEL",
        "niveau": "secteur",
        "famille_source": "institutionnel",
        "source_nom": "CISA Cybersecurity Advisories",
        "source_url": (
            "https://www.cisa.gov/news-events/alerts/"
            "2026/12/03/cisa-adds-one-known-exploited-vulnerability-catalog"
        ),
        "capture": "captures/cisa-001.png",
        "date_collecte": "2026-12-04T10:34:42",
        "collecte_par": "Yazid KABRE",
        "resume": (
            "Bulletin institutionnel : CISA Adds One Known "
            "Exploited Vulnerability to Catalog"
        ),
        "client_concerne": None,
        "actif_concerne": None,
        "iocs": [],
        "cotation_amiraute": "B2",
        "tlp": "TLP:CLEAR",
        "score": None,
        "hypothese_liee": None
    },
    {
        "id": "INT-INST-20261204-002",
        "statut": "RÉEL",
        "niveau": "secteur",
        "famille_source": "institutionnel",
        "source_nom": "CISA Cybersecurity Advisories",
        "source_url": (
            "https://www.cisa.gov/resources-tools/resources/"
            "defense-critical-infrastructure-community-coordination-guide"
        ),
        "capture": "captures/cisa-002.png",
        "date_collecte": "2026-12-04T10:34:42",
        "collecte_par": "Yazid KABRE",
        "resume": (
            "Bulletin institutionnel : Defense Critical "
            "Infrastructure Community Coordination Guide"
        ),
        "client_concerne": None,
        "actif_concerne": None,
        "iocs": [],
        "cotation_amiraute": "B2",
        "tlp": "TLP:CLEAR",
        "score": None,
        "hypothese_liee": None
    },
    {
        "id": "INT-INST-20261204-003",
        "statut": "RÉEL",
        "niveau": "secteur",
        "famille_source": "institutionnel",
        "source_nom": "INTERPOL (rapport africain 2026)",
        "source_url": (
            "https://www.interpol.int/News-and-Events/News/2026/"
            "INTERPOL-report-finds-AI-linked-to-more-than-half-of-cybercrime-in-Africa"
        ),
        "capture": "captures/inst-001.png",
        "date_collecte": "2026-12-04T12:08:04+01:00",
        "collecte_par": "Yazid KABRE",
        "resume": (
            "Rapport INTERPOL 2026 sur les cybermenaces en Afrique "
            "(36 pays répondants) : l’IA est liée à plus de la moitié "
            "des cybercrimes déclarés. La cybercriminalité devient "
            "industrialisée et transfrontalière."
        ),
        "client_concerne": None,
        "actif_concerne": None,
        "iocs": [],
        "cotation_amiraute": "B2",
        "tlp": "TLP:CLEAR",
        "score": None,
        "hypothese_liee": None
    },
    {
        "id": "INT-OSINT-20261204-001",
        "statut": "RÉEL",
        "niveau": "secteur",
        "famille_source": "osint",
        "source_nom": "The Star (Kenya)",
        "source_url": (
            "https://www.the-star.co.ke/news/2026-08-05-"
            "interpol-kenyans-lost-sh500m-in-sim-swap-fraud"
        ),
        "capture": "captures/osint-001.png",
        "date_collecte": "2026-12-04T12:08:04+01:00",
        "collecte_par": "Yazid KABRE",
        "resume": (
            "Article de presse sur le rapport INTERPOL 2026 : "
            "hausse de la fraude au SIM swap au Kenya en 2025 "
            "et ciblage des services de mobile money."
        ),
        "client_concerne": None,
        "actif_concerne": None,
        "iocs": [],
        "cotation_amiraute": "B2",
        "tlp": "TLP:CLEAR",
        "score": None,
        "hypothese_liee": None
    },
    {
        "id": "INT-OSINT-20261204-002",
        "statut": "RÉEL",
        "niveau": "secteur",
        "famille_source": "osint",
        "source_nom": "iMaliMatters",
        "source_url": (
            "https://imalimatters.co.za/"
            "worlds-manufacturing-sector-faces-rising-cyber-threats/"
        ),
        "capture": "captures/osint-002.png",
        "date_collecte": "2026-12-04T12:08:04+01:00",
        "collecte_par": "Yazid KABRE",
        "resume": (
            "Article du 30/09/2025 sur les cybermenaces du secteur "
            "manufacturier africain : rançongiciels, vente d’accès "
            "aux réseaux industriels et moyenne annoncée de "
            "1 872 attaques par semaine selon le fournisseur cité."
        ),
        "client_concerne": None,
        "actif_concerne": None,
        "iocs": [],
        "cotation_amiraute": "C3",
        "tlp": "TLP:CLEAR",
        "score": None,
        "hypothese_liee": None
    },
    {
        "id": "INT-TG-20261204-001",
        "statut": "RÉEL",
        "niveau": "secteur",
        "famille_source": "telegram",
        "source_nom": "The Hacker News (Telegram public)",
        "source_url": "https://t.me/s/thehackernews?q=africa+telecom",
        "capture": "captures/tg-001.png",
        "date_collecte": "2026-12-04T13:25:18",
        "collecte_par": "Yazid KABRE",
        "resume": (
            "Publication du 20/11/2024 sur le canal public "
            "The Hacker News : le groupe Liminal Panda cible "
            "les opérateurs télécoms en Afrique et en Asie du Sud "
            "avec les outils SIGTRANslator et PingPong pour "
            "intercepter les données mobiles."
        ),
        "client_concerne": None,
        "actif_concerne": None,
        "iocs": [],
        "cotation_amiraute": "B2",
        "tlp": "TLP:CLEAR",
        "score": None,
        "hypothese_liee": None
    },
    {
        "id": "INT-DW-20261108-001",
        "statut": "RÉEL",
        "niveau": "secteur",
        "famille_source": "dark_web",
        "source_nom": "Ahmia (Tor)",
        "source_url": (
            "http://juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion"
        ),
        "capture": "captures/ahmia-001.png",
        "date_collecte": "2026-11-08T21:15:00",
        "collecte_par": "Yazid KABRE",
        "resume": (
            "Recherche passive Ahmia (africa industry leak) : "
            "mention du groupe de rançongiciel Sarcoma Group "
            "recoupée en sources ouvertes, aucun lien .onion ouvert."
        ),
        "client_concerne": None,
        "actif_concerne": None,
        "iocs": [],
        "cotation_amiraute": "D2",
        "tlp": "TLP:AMBER",
        "score": None,
        "hypothese_liee": None
    }
]


# ============================================================
# NORMALISATION DES COLLECTES
# ============================================================

def normalize_collection(collection):
    """
    Convertit une collecte réelle vers la structure commune
    utilisée par les modules de la plateforme.
    """

    normalized_iocs = [
        {
            "type": ioc["type"],
            "value": ioc["valeur"]
        }
        for ioc in collection.get("iocs", [])
    ]

    return {
        "id": collection["id"],
        "type": "collecte_reelle",
        "status": "reel",
        "simulated": False,

        "text": collection["resume"],
        "label": None,

        "source": {
            "name": collection["source_nom"],
            "type": collection["famille_source"],
            "url": collection["source_url"]
        },

        "dates": {
            "collected_at": collection["date_collecte"]
        },

        "context": {
            "countries": [],
            "sectors": [],
            "threat_types": [],
            "technologies": []
        },

        "iocs": normalized_iocs,

        "entities": {
            "actors": [],
            "organizations": [],
            "countries": [],
            "sectors": [],
            "technologies": []
        },

        "admiralty": collection["cotation_amiraute"],
        "tlp": collection["tlp"],

        "client": collection["client_concerne"],
        "asset": collection["actif_concerne"],
        "score": collection["score"],
        "hypothesis": collection["hypothese_liee"],

        "niveau": collection["niveau"],
        "famille_source": collection["famille_source"],
        "capture": collection["capture"],
        "collecte_par": collection["collecte_par"]
    }


# ============================================================
# INTÉGRATION DANS LE DATASET EXISTANT
# ============================================================

def integrate_real_data():

    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Dataset introuvable : {DATASET_PATH}"
        )

    # Charger les publications existantes.
    publications = []

    with DATASET_PATH.open("r", encoding="utf-8") as file:
        for line_number, line in enumerate(file, start=1):

            if not line.strip():
                continue

            try:
                publications.append(json.loads(line))
            except json.JSONDecodeError as error:
                raise ValueError(
                    f"JSON invalide à la ligne {line_number}"
                ) from error

    existing_ids = {
        publication["id"]
        for publication in publications
        if "id" in publication
    }

    print("\n" + "=" * 65)
    print("INTÉGRATION DES COLLECTES RÉELLES")
    print("=" * 65)

    print(f"\nPublications existantes : {len(publications)}")

    # Identifier les nouvelles collectes.
    new_publications = []

    for collection in REAL_COLLECTIONS:

        collection_id = collection["id"]

        if collection_id in existing_ids:
            print(f"[IGNORÉ] {collection_id} : déjà présent")
            continue

        normalized = normalize_collection(collection)
        new_publications.append(normalized)

        print(f"[AJOUT] {collection_id}")

    if not new_publications:
        print("\nAucune nouvelle collecte à intégrer.")
        return

    # Créer une sauvegarde horodatée avant toute modification.
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    backup_path = DATASET_PATH.with_name(
        f"publications_backup_{timestamp}.jsonl"
    )

    shutil.copy2(DATASET_PATH, backup_path)

    print(f"\nSauvegarde créée : {backup_path.name}")

    # Ajouter les nouvelles publications.
    all_publications = publications + new_publications

    # Écriture temporaire pour éviter une modification partielle.
    temporary_path = DATASET_PATH.with_suffix(".tmp")

    with temporary_path.open("w", encoding="utf-8", newline="\n") as file:

        for publication in all_publications:
            file.write(
                json.dumps(publication, ensure_ascii=False) + "\n"
            )

    # Remplacement du dataset après écriture complète.
    temporary_path.replace(DATASET_PATH)

    # Vérification finale.
    print("\n" + "=" * 65)
    print("BILAN DE L'INTÉGRATION")
    print("=" * 65)

    print(f"Anciennes publications : {len(publications)}")
    print(f"Nouvelles collectes ajoutées : {len(new_publications)}")
    print(f"Total final : {len(all_publications)}")

    print("\nCollectes réelles présentes :")

    for publication in all_publications:
        if publication.get("simulated") is False:
            print(" -", publication["id"])

    print("\nIntégration terminée.")


if __name__ == "__main__":
    integrate_real_data()
