import json
import requests
import xml.etree.ElementTree as ET
from datetime import datetime
from urllib.parse import urlparse

with open("config_sources.json", "r", encoding="utf-8") as f:
    CONFIG = json.load(f)

MAINTENANT = datetime.now()
HORODATAGE = MAINTENANT.strftime("%Y-%m-%dT%H:%M:%S")
DATE_TAG = MAINTENANT.strftime("%Y%m%d")
HEADERS = {"User-Agent": "Mozilla/5.0 (projet etudiant PIC, collecte passive)"}

def defang(texte):
    return texte.replace("http", "hxxp").replace(".", "[.]")

def entree(idx, prefixe, famille, nom, url, resume, iocs):
    return {
        "id": f"INT-{prefixe}-{DATE_TAG}-{idx:03d}",
        "statut": "RÉEL",
        "niveau": "secteur",
        "famille_source": famille,
        "source_nom": nom,
        "source_url": url,
        "capture": None,
        "date_collecte": HORODATAGE,
        "collecte_par": "Yazid KABRE",
        "resume": resume[:300],
        "client_concerne": None,
        "actif_concerne": None,
        "iocs": iocs,
        "cotation_amiraute": None,
        "tlp": "TLP:CLEAR",
        "score": None,
        "hypothese_liee": None,
    }

def est_afrique(u):
    hote = urlparse(u).hostname or ""
    return any(hote.endswith("." + t) for t in CONFIG["tld_afrique"])

resultats = []

try:
    src = CONFIG["flux_cti_ouverts"][0]
    r = requests.get(src, headers=HEADERS, timeout=20)
    r.raise_for_status()
    urls = [l.strip() for l in r.text.splitlines() if l.strip()]
    choisies = [u for u in urls if est_afrique(u)][:2]
    note = ""
    if not choisies:
        choisies = urls[:2]
        note = " (hors filtre Afrique : aucun domaine africain dans le flux aujourd'hui)"
    for i, u in enumerate(choisies, 1):
        resultats.append(entree(
            i, "CTI", "flux_cti", "OpenPhish Community Feed", src,
            "URL de hameçonnage signalée par le flux public : " + defang(u) + note,
            [{"type": "url", "valeur": u}]))
    print(f"OpenPhish : {len(choisies)} entrée(s)")
except Exception as e:
    print("Erreur OpenPhish :", e)

try:
    src = CONFIG["sources_institutionnelles"][0]
    r = requests.get(src, headers=HEADERS, timeout=20)
    r.raise_for_status()
    items = ET.fromstring(r.content).findall(".//item")[:2]
    for i, it in enumerate(items, 1):
        titre = (it.findtext("title") or "Bulletin CERT").strip()
        lien = (it.findtext("link") or src).strip()
        resultats.append(entree(
            i, "INST", "institutionnel", "CISA Cybersecurity Advisories", lien,
            "Bulletin institutionnel : " + titre, []))
    print(f"CISA : {len(items)} entrée(s)")
except Exception as e:
    print("Erreur CISA :", e)

nom = f"collecte_reelle_auto_{MAINTENANT.strftime('%Y%m%d_%H%M%S')}.json"
with open(nom, "w", encoding="utf-8") as f:
    json.dump(resultats, f, ensure_ascii=False, indent=2)
print(f"{len(resultats)} renseignement(s) écrits dans {nom}")
