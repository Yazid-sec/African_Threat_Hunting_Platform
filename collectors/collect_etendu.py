import argparse
import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import time
import unicodedata
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qsl, quote_plus, urlencode, urlparse, urlunparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import yaml
from bs4 import BeautifulSoup

DOSSIER = Path(__file__).resolve().parent
RACINE = DOSSIER.parent
FICHIER_CONFIG = DOSSIER / "config_etendu.json"
CONFIG = json.loads(FICHIER_CONFIG.read_text(encoding="utf-8-sig"))
PAUSE = max(0, float(CONFIG.get("pause_secondes", 2)))
MAINTENANT = datetime.now().astimezone()
HORODATAGE = MAINTENANT.isoformat(timespec="seconds")
DATE_TAG = MAINTENANT.strftime("%Y%m%d")
ENTETES = {"User-Agent": "PIC-CTI-Collector/2.0 (public passive collection)"}
SESSION = requests.Session()
_RETRY = Retry(
    total=int(CONFIG.get("tentatives_http", 3)),
    connect=int(CONFIG.get("tentatives_http", 3)),
    read=int(CONFIG.get("tentatives_http", 3)),
    backoff_factor=1.0,
    status_forcelist=(429, 500, 502, 503, 504),
    allowed_methods=frozenset(["GET"]),
    respect_retry_after_header=True,
)
_ADAPTER = HTTPAdapter(max_retries=_RETRY, pool_connections=20, pool_maxsize=20)
SESSION.mount("https://", _ADAPTER)
SESSION.mount("http://", _ADAPTER)
ATOM = "{http://www.w3.org/2005/Atom}"
DOSSIER_PREUVES = RACINE / "captures" / "collecte"


def normaliser(texte):
    texte = unicodedata.normalize("NFKD", str(texte or ""))
    return "".join(c for c in texte if not unicodedata.combining(c)).casefold()


def nettoyer(texte):
    texte = BeautifulSoup(str(texte or ""), "html.parser").get_text(" ")
    texte = re.sub(r"[\w.\-+]+@[\w.\-]+\.\w+", "[EMAIL_MASQUE]", texte)
    texte = re.sub(r"\+\d[\d\s().\-]{7,}\d", "[TEL_MASQUE]", texte)
    texte = re.sub(r"(?<![\w-])0\d(?:[ .\-]?\d{2}){4}(?![\w-])", "[TEL_MASQUE]", texte)
    return re.sub(r"\s+", " ", texte).strip()


def defang(url):
    url = str(url or "")
    url = re.sub(r"^https://", "hxxps://", url, flags=re.I)
    url = re.sub(r"^http://", "hxxp://", url, flags=re.I)
    return url.replace(".", "[.]" )


def normaliser_url_cti(valeur):
    """Normalise une URL pour reconnaître la même ressource entre plusieurs collectes."""
    try:
        p = urlparse(str(valeur or "").strip())
        if not p.scheme or not p.hostname:
            return str(valeur or "").strip()
        hote = p.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        port = p.port
        netloc = hote if not port or (p.scheme.lower(), port) in (("http", 80), ("https", 443)) else f"{hote}:{port}"
        params = [
            (k, v) for k, v in parse_qsl(p.query, keep_blank_values=True)
            if not (k.lower().startswith("utm_") or k.lower() in {"fbclid", "gclid", "mc_cid", "mc_eid"})
        ]
        params.sort()
        chemin = p.path or "/"
        return urlunparse((p.scheme.lower(), netloc, chemin, "", urlencode(params, doseq=True), ""))
    except (UnicodeError, ValueError):
        return str(valeur or "").strip()


def normaliser_ioc(type_ioc, valeur):
    """Normalise les IOC sans mélanger les types (IP, domaine, URL, hash, CVE)."""
    type_ioc = str(type_ioc or "").strip().lower()
    valeur = str(valeur or "").strip()
    if type_ioc == "url":
        return normaliser_url_cti(valeur)
    if type_ioc in {"domain", "hostname"}:
        try:
            return valeur.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            return valeur.lower().rstrip(".")
    if type_ioc == "ip":
        try:
            return str(ipaddress.ip_address(valeur))
        except ValueError:
            return valeur.lower()
    if type_ioc in {"sha256", "sha1", "md5", "hash"}:
        return valeur.lower()
    if type_ioc in {"cve", "vulnerability"}:
        return valeur.upper()
    return valeur.casefold()


def trouver(texte, mots):
    texte_normalise = normaliser(texte)
    trouves = []
    for mot in mots:
        mot_normalise = normaliser(mot).strip()
        if not mot_normalise:
            continue
        motif = r"(?<!\w)" + re.escape(mot_normalise) + r"(?!\w)"
        if re.search(motif, texte_normalise):
            trouves.append(mot)
    return list(dict.fromkeys(trouves))


def recuperer(url, timeout=None):
    """Télécharge uniquement des flux/pages publics en GET, avec délais et reprises."""
    timeout = timeout or int(CONFIG.get("flux_rss_timeout_secondes", 25))
    try:
        reponse = SESSION.get(url, headers=ENTETES, timeout=timeout)
        reponse.raise_for_status()
        return reponse
    finally:
        if PAUSE:
            time.sleep(PAUSE)


def lire_profils():
    dossier = RACINE / "profiles"
    profils = []
    for fichier in sorted(dossier.glob("*.y*ml")):
        try:
            profil = yaml.safe_load(fichier.read_text(encoding="utf-8-sig")) or {}
            if isinstance(profil, dict):
                profil["_fichier"] = fichier.name
                profils.append(profil)
        except (yaml.YAMLError, OSError) as erreur:
            print(f"Profil ignoré ({fichier.name}) : {erreur}")
    return profils


def extraire_textes(valeur):
    textes = []
    if isinstance(valeur, str):
        if valeur.strip():
            textes.append(valeur.strip())
    elif isinstance(valeur, dict):
        for element in valeur.values():
            textes.extend(extraire_textes(element))
    elif isinstance(valeur, (list, tuple, set)):
        for element in valeur:
            textes.extend(extraire_textes(element))
    return textes


def mots_des_profils(profils):
    mots_secteur = []
    termes_pays = []
    champs_profil = (
        "secteur", "sous_secteur", "technologies", "applications",
        "scenarios_prioritaires", "scénarios_prioritaires", "mots_cles",
        "mots-clés", "domaines", "marques"
    )
    for profil in profils:
        secteur = normaliser(profil.get("secteur", "")).strip()
        modules = CONFIG.get("modules_sectoriels", {})
        module = next((valeurs for nom, valeurs in modules.items()
                       if normaliser(nom).strip() == secteur), None)
        if module:
            mots_secteur.extend(module)
        elif secteur:
            print(f"Aucun module sectoriel configuré pour : {secteur}")
        for champ in champs_profil:
            mots_secteur.extend(extraire_textes(profil.get(champ)))
        codes_pays = profil.get("pays") or []
        if isinstance(codes_pays, str):
            codes_pays = [codes_pays]
        for code in codes_pays:
            code = str(code).upper()
            noms = CONFIG["pays"].get(code)
            if noms:
                termes_pays.extend(noms)
                drapeau = CONFIG["drapeaux"].get(code)
                if drapeau:
                    termes_pays.append(drapeau)
            else:
                print(f"Code pays absent de config_etendu.json : {code}")
    mots_secteur = sorted(set(m for m in mots_secteur if str(m).strip()), key=normaliser)
    mots_afrique = sorted(set(CONFIG["termes_afrique"] + termes_pays), key=normaliser)
    return mots_secteur, mots_afrique


def requetes_telegram(profils):
    requetes = list(CONFIG["telegram"].get("requetes", []))
    for profil in profils:
        for code in profil.get("pays") or []:
            noms = CONFIG["pays"].get(str(code).upper())
            if noms:
                requetes.append(noms[0])
    return list(dict.fromkeys(q.strip() for q in requetes if isinstance(q, str) and q.strip()))


def charger_entrees_json(fichier):
    try:
        donnees = json.loads(fichier.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return []
    if isinstance(donnees, dict):
        donnees = donnees.get("renseignements", [])
    return donnees if isinstance(donnees, list) else []


class Registre:
    def __init__(self):
        self.ids = set()
        self.urls_sources = set()
        self.urls_ioc = set()
        self.ips = set()
        self.iocs = set()
        self.cves = set()
        self.compteurs = {}
        self.flux_phishing = []
        self.preuves_creees = []
        dossier_exports = RACINE / "exports"
        for fichier in dossier_exports.glob("*.json"):
            for entree in charger_entrees_json(fichier):
                if not isinstance(entree, dict):
                    continue
                identifiant = entree.get("id")
                if identifiant:
                    self.ids.add(identifiant)
                source_url = entree.get("source_url")
                if source_url:
                    self.urls_sources.add(normaliser_url_cti(source_url))
                for ioc in entree.get("iocs") or []:
                    if not isinstance(ioc, dict) or not ioc.get("valeur"):
                        continue
                    type_ioc = str(ioc.get("type") or "").lower()
                    valeur = normaliser_ioc(type_ioc, ioc["valeur"])
                    if type_ioc == "url":
                        self.urls_ioc.add(valeur)
                    elif type_ioc == "ip":
                        self.ips.add(valeur)
                    else:
                        self.iocs.add((type_ioc, valeur))
                for cve in entree.get("vulnerabilites") or []:
                    if cve:
                        self.cves.add(str(cve).upper())

    def deja_vu_url_source(self, url):
        return normaliser_url_cti(url) in self.urls_sources

    def deja_vu_url_ioc(self, url):
        return normaliser_url_cti(url) in self.urls_ioc

    def deja_vu_ip(self, adresse):
        return normaliser_ioc("ip", adresse) in self.ips

    def deja_vu_cve(self, cve):
        return str(cve or "").upper() in self.cves

    def nouvelle_entree(self, prefixe, famille, nom, url, resume, cotation,
                        iocs=None, mots=None, region="mondial", vulnerabilites=None,
                        date_publication=None, details_preuve=None):
        iocs = iocs or []
        vulnerabilites = vulnerabilites or []
        while True:
            self.compteurs[prefixe] = self.compteurs.get(prefixe, 0) + 1
            identifiant = f"INT-{prefixe}-{DATE_TAG}-{self.compteurs[prefixe]:03d}"
            if identifiant not in self.ids:
                break
        self.ids.add(identifiant)
        resume = nettoyer(resume)[:500]
        contenu_hash = json.dumps(
            {"url": url, "resume": resume, "iocs": iocs, "vulnerabilites": vulnerabilites},
            ensure_ascii=False, sort_keys=True
        )
        empreinte = hashlib.sha256(contenu_hash.encode("utf-8")).hexdigest()

        entree = {
            "id": identifiant,
            "statut": "RÉEL",
            "niveau": "secteur",
            "famille_source": famille,
            "source_nom": nom,
            "source_url": url,
            "capture": None,
            "date_collecte": HORODATAGE,
            "collecte_par": "Yazid KABRE",
            "resume": resume,
            "client_concerne": None,
            "actif_concerne": None,
            "iocs": iocs,
            "cotation_amiraute": cotation,
            "tlp": "TLP:CLEAR",
            "score": None,
            "hypothese_liee": None,
            "cotation_statut": "proposée, à valider par un analyste",
            "pertinence_regionale": region,
            "mots_cles_declencheurs": list(dict.fromkeys(mots or [])),
            "empreinte_sha256": empreinte,
        }
        if vulnerabilites:
            entree["vulnerabilites"] = list(dict.fromkeys(vulnerabilites))
        if date_publication:
            entree["date_publication"] = date_publication

        # Preuve de provenance minimale, sans archiver la page brute ni des données personnelles.
        DOSSIER_PREUVES.mkdir(parents=True, exist_ok=True)
        chemin_preuve = DOSSIER_PREUVES / f"{identifiant}.json"
        preuve = {
            "id": identifiant,
            "source_nom": nom,
            "source_url": url,
            "date_collecte": HORODATAGE,
            "empreinte_sha256": empreinte,
            "resume_sanitise": resume,
            "ioc_defang": [
                {"type": i.get("type"), "valeur": defang(i.get("valeur", ""))}
                for i in iocs if isinstance(i, dict)
            ],
            "details": details_preuve or {},
        }
        chemin_temp = chemin_preuve.with_suffix(".json.tmp")
        chemin_temp.write_text(json.dumps(preuve, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        chemin_temp.replace(chemin_preuve)
        entree["capture"] = chemin_preuve.relative_to(RACINE).as_posix()
        self.preuves_creees.append(entree["capture"])

        if url:
            self.urls_sources.add(normaliser_url_cti(url))
        for ioc in iocs:
            if not isinstance(ioc, dict) or not ioc.get("valeur"):
                continue
            type_ioc = str(ioc.get("type") or "").lower()
            valeur = normaliser_ioc(type_ioc, ioc["valeur"])
            if type_ioc == "url":
                self.urls_ioc.add(valeur)
            elif type_ioc == "ip":
                self.ips.add(valeur)
            else:
                self.iocs.add((type_ioc, valeur))
        self.cves.update(str(cve).upper() for cve in vulnerabilites if cve)
        return entree


def domaine_africain(hote):
    hote = (hote or "").lower().rstrip(".")
    return any(hote == t or hote.endswith("." + t) for t in CONFIG["tld_afrique"])


def collecter_openphish(registre):
    source = CONFIG["flux_cti"]
    lignes = [ligne.strip() for ligne in recuperer(source["url"]).text.splitlines() if ligne.strip()]
    registre.flux_phishing = lignes
    entrees = []
    deja_vues = set()
    for url in lignes:
        parsed = urlparse(url)
        hote = (parsed.hostname or "").lower()
        if parsed.scheme not in ("http", "https") or not hote or not domaine_africain(hote):
            continue
        if registre.deja_vu_url_ioc(url) or url in deja_vues:
            continue
        deja_vues.add(url)
        entrees.append(registre.nouvelle_entree(
            "CTI", "flux_cti", source["nom"], source["url"],
            "URL signalée par le flux public OpenPhish, associée à un domaine africain : " + defang(url),
            source["cotation"], iocs=[{"type": "url", "valeur": url}], region="afrique",
            mots=["phishing"], details_preuve={"indicateur": defang(url)}
        ))
        if len(entrees) >= CONFIG["plafonds"]["openphish"]:
            break
    return entrees


def resoudre(hote):
    try:
        infos = socket.getaddrinfo(hote, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
        for info in infos:
            adresse = info[4][0]
            if ipaddress.ip_address(adresse).is_global:
                return adresse
    except (OSError, ValueError):
        pass
    return None


def interroger_internetdb(adresse):
    base = CONFIG["internetdb"]["url"].rstrip("/")
    return _requete_internetdb(f"{base}/{adresse}")


def _requete_internetdb(url):
    try:
        reponse = SESSION.get(url, headers=ENTETES, timeout=20)
        if reponse.status_code == 404:
            return None
        reponse.raise_for_status()
        return reponse.json()
    finally:
        if PAUSE:
            time.sleep(PAUSE)


def collecter_internetdb(registre):
    source = CONFIG["internetdb"]
    hotes = list(dict.fromkeys((urlparse(url).hostname or "").lower() for url in registre.flux_phishing))
    hotes = [hote for hote in hotes if hote]
    hotes.sort(key=lambda hote: not domaine_africain(hote))
    entrees, tentatives, ips_vues = [], 0, set()
    for hote in hotes:
        if len(entrees) >= source["plafond"] or tentatives >= source["tentatives_max"]:
            break
        try:
            ip_obj = ipaddress.ip_address(hote)
            adresse = str(ip_obj) if ip_obj.version == 4 and ip_obj.is_global else None
        except ValueError:
            adresse = resoudre(hote)
        if not adresse or adresse in ips_vues or registre.deja_vu_ip(adresse):
            continue
        ips_vues.add(adresse)
        tentatives += 1
        donnees = interroger_internetdb(adresse)
        if not donnees:
            continue
        ports = donnees.get("ports") or []
        vulns = donnees.get("vulns") or []
        if not ports and not vulns:
            continue
        etiquettes = ", ".join(donnees.get("tags") or []) or "aucune"
        resume = (
            f"Résultat public Shodan InternetDB pour l'adresse liée au domaine {hote} : "
            f"{adresse}; ports répertoriés : {', '.join(str(p) for p in ports[:10]) or 'aucun'}; "
            f"CVE répertoriées : {', '.join(vulns[:10]) or 'aucune'}; étiquettes : {etiquettes}."
        )
        iocs = [{"type": "ip", "valeur": adresse}]
        if hote != adresse:
            iocs.append({"type": "domain", "valeur": hote})
        entrees.append(registre.nouvelle_entree(
            "SA", "surface_attaque", source["nom"], source["url"].rstrip("/") + "/" + adresse,
            resume, source["cotation"], iocs=iocs, vulnerabilites=vulns[:20],
            region="afrique" if domaine_africain(hote) else "mondial",
            mots=["surface d'attaque"],
            details_preuve={"adresse": adresse, "ports": ports[:20], "cve": vulns[:20], "tags": donnees.get("tags") or []}
        ))
    return entrees


def collecter_kev(registre, mots_secteur):
    source = CONFIG["kev"]
    catalogue = recuperer(source["url"]).json()
    limite = (MAINTENANT - timedelta(days=CONFIG["jours_kev"])).date()
    candidats = []
    for vuln in catalogue.get("vulnerabilities", []):
        cve = vuln.get("cveID", "")
        if not cve or registre.deja_vu_cve(cve):
            continue
        try:
            date_ajout = datetime.strptime(vuln.get("dateAdded", ""), "%Y-%m-%d").date()
        except (TypeError, ValueError):
            continue
        if date_ajout < limite:
            continue
        texte = " ".join(str(vuln.get(champ, "")) for champ in
                         ("vendorProject", "product", "vulnerabilityName", "shortDescription"))
        mots = trouver(texte, mots_secteur)
        if mots:
            rancon = vuln.get("knownRansomwareCampaignUse") == "Known"
            candidats.append((rancon, date_ajout, vuln, mots))
    candidats.sort(key=lambda item: (item[0], item[1]), reverse=True)
    entrees = []
    for rancon, date_ajout, vuln, mots in candidats[:CONFIG["plafonds"]["kev"]]:
        cve = vuln["cveID"]
        resume = (
            f"Vulnérabilité exploitée activement, référencée dans le catalogue CISA KEV "
            f"(ajoutée le {date_ajout}) : {cve}, {vuln.get('vendorProject', '')} "
            f"{vuln.get('product', '')}. Usage par des rançongiciels : "
            f"{'connu' if rancon else 'non confirmé'}."
        )
        entrees.append(registre.nouvelle_entree(
            "KEV", "institutionnel", source["nom"], source["page"], resume,
            source["cotation"], mots=mots, vulnerabilites=[cve],
            details_preuve={"cve": cve, "date_ajout": str(date_ajout),
                            "vendor": vuln.get("vendorProject"), "produit": vuln.get("product"),
                            "known_ransomware_campaign_use": vuln.get("knownRansomwareCampaignUse")}
        ))
    return entrees


def lire_flux(contenu):
    racine = ET.fromstring(contenu)
    elements = racine.findall(".//item") or racine.findall(f".//{ATOM}entry")
    articles = []
    for element in elements:
        titre = element.findtext("title") or element.findtext(f"{ATOM}title") or ""
        lien = element.findtext("link") or ""
        if not lien:
            balise = element.find(f"{ATOM}link")
            lien = balise.get("href", "") if balise is not None else ""
        resume = element.findtext("description") or element.findtext(f"{ATOM}summary") or ""
        if not resume:
            resume = element.findtext("{http://purl.org/rss/1.0/modules/content/}encoded") or ""
        articles.append((nettoyer(titre), lien.strip(), nettoyer(resume)))
    return articles


def collecter_rss(flux, registre, mots_secteur, mots_afrique):
    prefixe = "INST" if flux["famille"] == "institutionnel" else "OSINT"
    entrees, mondial = [], 0
    articles = lire_flux(recuperer(flux["url"]).content)
    for titre, lien, resume in articles:
        if not titre or not lien or registre.deja_vu_url_source(lien):
            continue
        texte = titre + " " + resume
        secteur = trouver(texte, mots_secteur)
        afrique = trouver(texte, mots_afrique)
        socle = trouver(texte, CONFIG["socle_commun"])
        if afrique and (secteur or socle):
            region = "afrique"
        elif secteur and socle and mondial < CONFIG["plafonds"]["rss_mondial_par_flux"]:
            region = "mondial"
            mondial += 1
        elif len(secteur) >= 2 and mondial < CONFIG["plafonds"]["rss_mondial_par_flux"]:
            region = "mondial"
            mondial += 1
        else:
            continue
        entrees.append(registre.nouvelle_entree(
            prefixe, flux["famille"], flux["nom"], lien,
            f"Publication de {flux['nom']} : {titre}. {resume}", flux["cotation"],
            mots=sorted(set(secteur + afrique + socle), key=normaliser), region=region,
            details_preuve={"titre": titre, "extrait_sanitise": resume[:500]}
        ))
        if len(entrees) >= CONFIG["plafonds"]["rss_par_flux"]:
            break
    return entrees


def lire_messages(html):
    page = BeautifulSoup(html, "html.parser")
    messages = []
    for bloc in page.select("div.tgme_widget_message[data-post]"):
        post = bloc.get("data-post", "")
        try:
            numero = int(post.rsplit("/", 1)[1])
        except (IndexError, ValueError):
            continue
        zone = bloc.select_one(".tgme_widget_message_text")
        lien_date = bloc.select_one("a.tgme_widget_message_date")
        if zone is None or lien_date is None:
            continue
        balise = lien_date.find("time")
        date = None
        if balise is not None and balise.get("datetime"):
            try:
                valeur = balise["datetime"].replace("Z", "+00:00")
                date = datetime.fromisoformat(valeur)
                if date.tzinfo is None:
                    date = date.replace(tzinfo=timezone.utc)
                else:
                    date = date.astimezone(timezone.utc)
            except ValueError:
                date = None
        lien = lien_date.get("href") or f"https://t.me/{post}"
        messages.append((numero, lien, date, zone.get_text(" ", strip=True)))
    return messages


def collecter_telegram(canal, registre, requetes, mots_secteur, mots_afrique):
    reglages = CONFIG["telegram"]
    limite = datetime.now(timezone.utc) - timedelta(days=reglages["jours"])
    entrees, lus = [], 0
    for requete in requetes:
        avant = None
        for _ in range(reglages["pages_max"]):
            url = f"https://t.me/s/{canal['canal']}?q={quote_plus(requete)}"
            if avant:
                url += f"&before={avant}"
            messages = lire_messages(recuperer(url).text)
            if not messages:
                break
            lus += len(messages)
            for numero, lien, date, texte in messages:
                if registre.deja_vu_url_source(lien) or date is None or date < limite:
                    continue
                propre = nettoyer(texte)
                correspondance_requete = trouver(propre, [requete])
                secteur = trouver(propre, mots_secteur)
                afrique = trouver(propre, mots_afrique)
                if not (correspondance_requete and secteur and afrique):
                    continue
                mots = sorted(set(correspondance_requete + secteur + afrique), key=normaliser)
                resume = (
                    f"Publication publique du {date.strftime('%d/%m/%Y')} sur le canal "
                    f"{canal['nom']}; mots-clés vérifiés : {', '.join(mots)}."
                )
                entrees.append(registre.nouvelle_entree(
                    "TG", "telegram", f"Telegram public ({canal['nom']})", lien,
                    resume, canal["cotation"], mots=mots, region="afrique",
                    date_publication=date.isoformat(),
                    details_preuve={"canal": canal["canal"], "numero_publication": numero,
                                    "date_publication": date.isoformat(), "requete": requete}
                ))
                if len(entrees) >= CONFIG["plafonds"]["telegram_par_canal"]:
                    return entrees, lus
            avant = min(message[0] for message in messages)
    return entrees, lus


def afficher_familles():
    compte = {}
    for fichier in (RACINE / "exports").glob("*.json"):
        for entree in charger_entrees_json(fichier):
            if isinstance(entree, dict) and entree.get("statut") == "RÉEL":
                famille = entree.get("famille_source") or "non renseignée"
                compte[famille] = compte.get(famille, 0) + 1
    print("Fiches RÉEL par famille : " + ", ".join(f"{k} {v}" for k, v in sorted(compte.items())))


def ajouter_au_journal(sortie, bilan, total):
    journal = RACINE / "docs" / "journal-collecte.md"
    if not journal.exists():
        return
    consultees = ", ".join(nom for nom, resultat in bilan if resultat != "échec") or "aucune"
    detail = ", ".join(f"{nom} {resultat}" for nom, resultat in bilan)
    nom_sortie = sortie.name if sortie else "aucun export (0 nouvelle fiche)"
    ligne = (
        f"| {MAINTENANT.strftime('%d/%m/%Y, %H:%M %z')} | Yazid KABRE | Collecte automatisée de flux publics "
        f"| {consultees} | {total} fiche(s); {nom_sortie} ({detail}) | En attente |"
    )
    contenu = journal.read_text(encoding="utf-8-sig").rstrip("\r\n")
    if ligne in contenu.splitlines():
        print("Entrée déjà présente dans le journal : aucune duplication.")
        return
    journal.write_text(contenu + "\n" + ligne + "\n", encoding="utf-8")
    print("Journal de collecte mis à jour.")



def ecrire_bilan_quotidien(bilan, total, erreurs, sortie):
    """Écrit un bilan machine-readable dans reports/, même si aucune fiche n'a été créée."""
    dossier = RACINE / "reports"
    dossier.mkdir(parents=True, exist_ok=True)
    # Un fichier par exécution pour conserver l'historique de la journée.
    chemin = dossier / f"bilan_collecte_{MAINTENANT.strftime('%Y%m%d_%H%M%S')}.json"
    donnees = {
        "date_execution": HORODATAGE,
        "elements_uniques_collectes": total,
        "export_fiches": sortie.name if sortie else None,
        "sources": [{"nom": nom, "resultat": resultat} for nom, resultat in bilan],
        "erreurs": erreurs,
        "note": "Le volume dépend des publications réellement disponibles et des filtres de pertinence; aucun élément n'est fabriqué."
    }
    temporaire = chemin.with_suffix(".json.tmp")
    temporaire.write_text(json.dumps(donnees, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temporaire.replace(chemin)
    return chemin


def installer_tache_quotidienne(heure="07:00"):
    """Crée une tâche Windows quotidienne, sans ajouter de dossier au dépôt."""
    if sys.platform != "win32":
        raise SystemExit("L'installation automatique intégrée est prévue pour Windows.")
    if not re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", heure):
        raise SystemExit("Heure invalide. Format attendu : HH:MM (ex. 07:00).")
    nom = "PIC-Collecte-CTI-Quotidienne"
    python_exe = Path(sys.executable).resolve()
    script = Path(__file__).resolve()
    commande = f'"{python_exe}" "{script}"'
    resultat = subprocess.run(
        ["schtasks", "/Create", "/SC", "DAILY", "/ST", heure, "/TN", nom,
         "/TR", commande, "/F", "/RL", "LIMITED"],
        capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    if resultat.returncode != 0:
        raise SystemExit("Échec de création de la tâche Windows : " + (resultat.stderr or resultat.stdout).strip())
    print(resultat.stdout.strip() or f"Tâche {nom} créée à {heure} chaque jour.")
    print("La tâche utilise l'interpréteur Python courant. Le PC doit être allumé; selon la configuration Windows, la session utilisateur peut devoir être ouverte.")


def self_test():
    """Contrôles locaux uniquement : aucun accès réseau."""
    try:
        json.loads(FICHIER_CONFIG.read_text(encoding="utf-8-sig"))
    except Exception as erreur:
        raise SystemExit(f"Configuration JSON invalide : {erreur}")
    profils = lire_profils()
    if not profils:
        raise SystemExit("Aucun profil YAML valide dans profiles/.")
    mots_secteur, mots_afrique = mots_des_profils(profils)
    attendu = "https://example.com/avis?id=7"
    obtenu = normaliser_url_cti("HTTPS://Example.COM:443/avis?utm_source=test&id=7#section")
    if obtenu != attendu:
        raise SystemExit(f"Échec normalisation URL : {obtenu}")
    if normaliser_ioc("ip", "2001:0db8::1") != "2001:db8::1":
        raise SystemExit("Échec normalisation IP.")
    if not CONFIG.get("flux_rss"):
        raise SystemExit("Aucun flux RSS configuré.")
    print("TEST LOCAL RÉUSSI (aucune collecte réseau exécutée)")
    print(f"Profils YAML valides : {len(profils)}")
    print(f"Flux RSS configurés : {len(CONFIG['flux_rss'])}")
    print(f"Mots sectoriels chargés : {len(mots_secteur)} | termes régionaux : {len(mots_afrique)}")
    print(f"Telegram activé : {'oui' if CONFIG.get('telegram', {}).get('actif', False) else 'non'}")


def supprimer_tache_quotidienne():
    if sys.platform != "win32":
        raise SystemExit("Cette commande est prévue pour Windows.")
    resultat = subprocess.run(
        ["schtasks", "/Delete", "/TN", "PIC-Collecte-CTI-Quotidienne", "/F"],
        capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    if resultat.returncode != 0:
        raise SystemExit((resultat.stderr or resultat.stdout).strip())
    print(resultat.stdout.strip())



def _executer_collecte():
    profils = lire_profils()
    if not profils:
        raise SystemExit("Aucun profil YAML valide trouvé dans profiles/.")
    mots_secteur, mots_afrique = mots_des_profils(profils)
    print(f"Profils : {len(profils)} | mots sectoriels : {len(mots_secteur)} | termes régionaux : {len(mots_afrique)}")
    registre = Registre()

    taches = [
        ("OpenPhish", lambda: collecter_openphish(registre)),
        ("CISA KEV", lambda: collecter_kev(registre, mots_secteur)),
    ]
    for flux in CONFIG["flux_rss"]:
        taches.append((flux["nom"], lambda f=flux: collecter_rss(f, registre, mots_secteur, mots_afrique)))
    taches.append(("Shodan InternetDB (enrichissement)", lambda: collecter_internetdb(registre)))
    if CONFIG.get("telegram", {}).get("actif", False):
        requetes = requetes_telegram(profils)
        for canal in CONFIG["telegram"].get("canaux", []):
            taches.append((f"Telegram {canal['nom']}",
                           lambda c=canal: collecter_telegram(c, registre, requetes, mots_secteur, mots_afrique)))

    resultats, bilan, erreurs = [], [], []
    for nom, tache in taches:
        try:
            retour = tache()
            entrees = retour[0] if isinstance(retour, tuple) else retour
            resultats.extend(entrees)
            bilan.append((nom, len(entrees)))
            print(f"{nom} : {len(entrees)} élément(s) unique(s)")
        except Exception as erreur:
            message = f"{nom}: {type(erreur).__name__}: {erreur}"
            erreurs.append(message)
            bilan.append((nom, "échec"))
            print(f"{nom} : échec ({type(erreur).__name__}: {erreur})")

    sortie = None
    if resultats:
        dossier_exports = RACINE / "exports"
        dossier_exports.mkdir(parents=True, exist_ok=True)
        sortie = dossier_exports / f"collecte_etendue_{MAINTENANT.strftime('%Y%m%d_%H%M%S')}.json"
        temporaire = sortie.with_suffix(".json.tmp")
        temporaire.write_text(json.dumps(resultats, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        temporaire.replace(sortie)
        print(f"{len(resultats)} élément(s) exporté(s) : {sortie.relative_to(RACINE)}")
    else:
        print("Aucun nouvel élément unique : aucun export de fiches créé.")

    ajouter_au_journal(sortie, bilan, len(resultats))
    bilan_path = ecrire_bilan_quotidien(bilan, len(resultats), erreurs, sortie)
    print(f"Bilan quotidien : {bilan_path.relative_to(RACINE)}")
    print("InternetDB est compté comme enrichissement, pas comme source indépendante de découverte.")
    print(f"Preuves de provenance créées : {len(registre.preuves_creees)}")
    afficher_familles()


def main():
    """Empêche deux collectes simultanées de créer les mêmes fiches."""
    verrou = RACINE / ".collecte_cti.lock"
    contenu_verrou = f"pid={os.getpid()}\ndebut={HORODATAGE}\n"
    try:
        fd = os.open(str(verrou), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    except FileExistsError:
        try:
            age = time.time() - verrou.stat().st_mtime
            if age > 12 * 60 * 60:
                verrou.unlink()
                fd = os.open(str(verrou), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            else:
                raise SystemExit("Une collecte semble déjà en cours (verrou .collecte_cti.lock). Aucune seconde collecte n'a été lancée.")
        except FileNotFoundError:
            fd = os.open(str(verrou), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fichier:
            fichier.write(contenu_verrou)
        _executer_collecte()
    finally:
        try:
            verrou.unlink()
        except FileNotFoundError:
            pass


def point_entree():
    analyseur = argparse.ArgumentParser(description="Collecteur CTI public et passif du projet PIC.")
    analyseur.add_argument("--self-test", action="store_true", help="Vérifications locales sans réseau.")
    analyseur.add_argument("--installer-tache", action="store_true", help="Programme une exécution quotidienne Windows.")
    analyseur.add_argument("--heure", default="07:00", help="Heure de la tâche quotidienne, HH:MM.")
    analyseur.add_argument("--supprimer-tache", action="store_true", help="Supprime la tâche quotidienne Windows.")
    args = analyseur.parse_args()
    if args.self_test:
        self_test()
    elif args.installer_tache:
        installer_tache_quotidienne(args.heure)
    elif args.supprimer_tache:
        supprimer_tache_quotidienne()
    else:
        main()


if __name__ == "__main__":
    point_entree()
