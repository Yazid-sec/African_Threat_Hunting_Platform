import argparse
import copy
import hashlib
import ipaddress
import json
import multiprocessing
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import unicodedata
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import parse_qsl, quote_plus, urlencode, urljoin, urlparse, urlunparse

import requests
from requests.adapters import HTTPAdapter
import yaml
from bs4 import BeautifulSoup

DOSSIER = Path(__file__).resolve().parent
RACINE = DOSSIER.parent
FICHIER_CONFIG = DOSSIER / 'config_etendu.json'
CONFIG = json.loads(FICHIER_CONFIG.read_text(encoding='utf-8-sig'))
VERSION = '3.0'
MAINTENANT = datetime.now().astimezone()
HORODATAGE = MAINTENANT.isoformat(timespec='seconds')
DATE_TAG = MAINTENANT.strftime('%Y%m%d')
EXECUTION = MAINTENANT.strftime('%Y%m%d_%H%M%S_%f')
DOSSIER_PREUVES = RACINE / 'captures' / 'collecte'
ATOM = '{http://www.w3.org/2005/Atom}'
ENTETES = {'User-Agent': 'PIC-CTI-Collector/3.0 (public passive collection)'}
SESSION = requests.Session()
SESSION.mount('https://', HTTPAdapter(max_retries=0))
SESSION.mount('http://', HTTPAdapter(max_retries=0))


def normaliser(texte):
    texte = unicodedata.normalize('NFKD', str(texte or '')).replace('\u2019', "'")
    return ''.join(c for c in texte if not unicodedata.combining(c)).casefold()


def nettoyer(texte):
    texte = BeautifulSoup(str(texte or ''), 'html.parser').get_text(' ')
    texte = re.sub(r'[\w.\-+]+@[\w.\-]+\.\w+', '[EMAIL_MASQUE]', texte)
    texte = re.sub(r'\+\d[\d\s().\-]{7,}\d', '[TEL_MASQUE]', texte)
    texte = re.sub(r'(?<![\w-])0\d(?:[ .\-]?\d{2}){4}(?![\w-])', '[TEL_MASQUE]', texte)
    return re.sub(r'\s+', ' ', texte).strip()


def defang(url):
    url = re.sub(r'^https://', 'hxxps://', str(url or ''), flags=re.I)
    url = re.sub(r'^http://', 'hxxp://', url, flags=re.I)
    return url.replace('.', '[.]')


def trouver(texte, mots):
    texte = normaliser(texte)
    return list(dict.fromkeys(str(mot) for mot in mots if str(mot).strip()
        and re.search(r'(?<!\w)' + re.escape(normaliser(mot)) + r'(?!\w)', texte)))


def empreinte(valeur):
    contenu = json.dumps(valeur, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(contenu.encode('utf-8')).hexdigest()


def ecrire_json(chemin, valeur):
    chemin = Path(chemin)
    chemin.parent.mkdir(parents=True, exist_ok=True)
    temporaire = chemin.with_suffix(chemin.suffix + '.tmp')
    with temporaire.open('w', encoding='utf-8', newline='\n') as sortie:
        json.dump(valeur, sortie, ensure_ascii=False, indent=2)
        sortie.write('\n')
        sortie.flush()
        os.fsync(sortie.fileno())
    os.replace(temporaire, chemin)


class FinBudget(Exception):
    pass


class SourceDifferee(Exception):
    def __init__(self, message, secondes=0):
        super().__init__(message)
        self.secondes = max(0, secondes)


class Budget:
    def __init__(self, secondes, requetes):
        self.fin = time.monotonic() + secondes
        self.maximum = requetes
        self.requetes = 0
        self.octets = 0
        self.derniere = {}

    def verifier(self):
        if time.monotonic() >= self.fin:
            raise FinBudget('Durée maximale atteinte.')
        if self.requetes >= self.maximum:
            raise FinBudget('Nombre maximal de requêtes atteint.')

    def attendre(self, secondes):
        if secondes >= self.fin - time.monotonic():
            raise FinBudget('Pause reportée à la prochaine exécution.')
        if secondes > 0:
            time.sleep(secondes)


def url_autorisee(url, hotes):
    p = urlparse(url)
    return (p.scheme == 'https' and p.hostname in hotes
            and not p.username and not p.password and p.port in (None, 443))


def recuperer(url, budget, hotes=None, timeout=None):
    hotes = set(hotes or [urlparse(url).hostname])
    reglages = CONFIG['collecte']
    timeout = timeout or reglages['timeout_secondes']
    essais = reglages['tentatives_http']
    limite = reglages['reponse_max_octets']
    actuelle = url
    derniere_erreur = None
    for tentative in range(essais):
        try:
            for redirection in range(6):
                budget.verifier()
                if not url_autorisee(actuelle, hotes):
                    raise ValueError('URL ou redirection hors du domaine autorisé : ' + actuelle)
                hote = urlparse(actuelle).hostname
                attente = reglages['pause_secondes'] - (time.monotonic() - budget.derniere.get(hote, 0))
                budget.attendre(max(0, attente))
                restant = max(0.1, budget.fin - time.monotonic())
                budget.requetes += 1
                budget.derniere[hote] = time.monotonic()
                with SESSION.get(actuelle, headers=ENTETES, allow_redirects=False,
                                 timeout=(min(10, restant), min(timeout, restant)), stream=True) as rep:
                    if rep.status_code in (429, 503):
                        valeur = rep.headers.get('Retry-After', '')
                        try:
                            secondes = int(valeur)
                        except ValueError:
                            try:
                                secondes = max(0, (parsedate_to_datetime(valeur) - datetime.now(timezone.utc)).total_seconds())
                            except (ValueError, TypeError, OverflowError):
                                secondes = 3600 if rep.status_code == 429 else 300
                        raise SourceDifferee(f'HTTP {rep.status_code} : source reportée.', secondes)
                    if rep.is_redirect:
                        actuelle = urljoin(actuelle, rep.headers.get('Location', ''))
                        destination = urlparse(actuelle)
                        if destination.scheme == 'http' and destination.hostname in hotes:
                            # Certains sites renvoient leur URL canonique en HTTP ; garder TLS.
                            actuelle = urlunparse(destination._replace(scheme='https',
                                netloc=destination.hostname if destination.port in (None, 80) else destination.netloc))
                        continue
                    rep.raise_for_status()
                    if int(rep.headers.get('Content-Length', 0) or 0) > limite:
                        raise ValueError('Réponse trop volumineuse.')
                    blocs, taille = [], 0
                    for bloc in rep.iter_content(65536):
                        if time.monotonic() >= budget.fin:
                            raise FinBudget('Durée maximale atteinte pendant le téléchargement.')
                        taille += len(bloc)
                        if taille > limite:
                            raise ValueError('Réponse trop volumineuse après décompression.')
                        blocs.append(bloc)
                    budget.octets += taille
                    rep._content = b''.join(blocs)
                    rep._content_consumed = True
                    if rep.encoding is None or rep.encoding.lower() == 'iso-8859-1':
                        rep.encoding = rep.apparent_encoding or 'utf-8'
                    return rep
            raise ValueError('Trop de redirections.')
        except (requests.Timeout, requests.ConnectionError) as erreur:
            derniere_erreur = erreur
            if tentative + 1 < essais:
                budget.attendre(min(2 ** tentative, 4))
    raise derniere_erreur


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



def lire_profils(racine=RACINE):
    profils = []
    for fichier in sorted((racine / 'profiles').glob('*.y*ml')):
        profil = yaml.safe_load(fichier.read_text(encoding='utf-8-sig'))
        if not isinstance(profil, dict) or not profil.get('secteur'):
            raise ValueError('Profil YAML invalide : ' + fichier.name)
        profil['_fichier'] = fichier.name
        profils.append(profil)
    if not profils:
        raise ValueError('Aucun profil YAML valide dans profiles/.')
    return profils


def criteres_des_profils(profils):
    criteres = []
    modules = {normaliser(k): v for k, v in CONFIG['modules_sectoriels'].items()}
    aliases = CONFIG.get('aliases_technologies', {})
    for profil in profils:
        mots = list(modules.get(normaliser(profil['secteur']), []))
        for champ in ('secteur', 'sous_secteur', 'technologies', 'applications', 'mots_cles', 'mots-clés'):
            mots.extend(extraire_textes(profil.get(champ)))
        for technologie in extraire_textes(profil.get('technologies')):
            mots.extend(aliases.get(normaliser(technologie), []))
        # Les marques fictives et les scénarios ne suffisent pas à prouver un secteur.
        if not profil.get('fictive'):
            mots.extend(extraire_textes(profil.get('marques')))
        criteres.append({'profil': profil['_fichier'], 'secteur': profil['secteur'],
                         'mots': sorted(set(mots), key=lambda mot: (normaliser(mot), mot))})
    return criteres


def correspondances_profils(texte, criteres):
    resultats = []
    for critere in criteres:
        mots = trouver(texte, critere['mots'])
        if mots:
            resultats.append({'profil': critere['profil'], 'secteur': critere['secteur'], 'mots': mots})
    return resultats


def correspondance_afrique(texte):
    # Une mention indique une pertinence possible, jamais un incident confirmé.
    texte = normaliser(texte)
    for ambigu in ('papua new guinea', 'papouasie-nouvelle-guinee', 'papouasie nouvelle guinee'):
        texte = texte.replace(ambigu, '')
    spans = []
    dictionnaire = dict(CONFIG['pays'])
    dictionnaire.update(CONFIG.get('territoires_africains', {}))
    for code, termes in dictionnaire.items():
        for terme in termes:
            motif = r'(?<!\w)' + re.escape(normaliser(terme)) + r'(?!\w)'
            spans.extend((m.start(), m.end(), code, terme) for m in re.finditer(motif, texte))
    retenus = [m for m in spans if not any(n[0] <= m[0] and n[1] >= m[1]
               and n[1]-n[0] > m[1]-m[0] for n in spans)]
    regions = trouver(texte, CONFIG['termes_afrique'])
    return sorted(set(m[2] for m in retenus)), sorted(set([m[3] for m in retenus] + regions))


def charger_entrees_json(fichier):
    try:
        donnees = json.loads(fichier.read_text(encoding='utf-8-sig'))
    except (OSError, ValueError) as erreur:
        raise ValueError(f'Export illisible, collecte arrêtée pour préserver la déduplication : {fichier.name}: {erreur}')
    if isinstance(donnees, dict):
        donnees = donnees.get('renseignements', [])
    return donnees if isinstance(donnees, list) else []


def cle_document(entree):
    if entree.get('cle_document'):
        return entree['cle_document']
    identifiant = str(entree.get('id', ''))
    if identifiant.startswith('INT-KEV-'):
        return 'kev:' + '|'.join(sorted(entree.get('vulnerabilites') or []))
    if entree.get('famille_source') == 'flux_cti':
        iocs = sorted((str(i.get('type', '')).lower(), normaliser_ioc(i.get('type'), i.get('valeur')))
                      for i in entree.get('iocs', []) if isinstance(i, dict))
        return 'ioc:' + empreinte(iocs)
    return normaliser_url_cti(entree.get('source_url', ''))


class Registre:
    def __init__(self, racine=RACINE):
        self.racine = racine
        self.ids = set()
        self.versions = {}
        self.anciens = {}
        self.derniers = {}
        self.compteurs = {}
        self.preuves_creees = []
        self.doublons_existants = []
        vus = {}
        for fichier in sorted((racine / 'exports').glob('*.json')):
            for entree in charger_entrees_json(fichier):
                if not isinstance(entree, dict) or not entree.get('id'):
                    continue
                self.ids.add(entree['id'])
                cle = cle_document(entree)
                if not cle:
                    continue
                signature = entree.get('empreinte_contenu')
                if signature:
                    self.versions.setdefault(cle, set()).add(signature)
                else:
                    self.anciens[cle] = entree['id']
                self.derniers[cle] = entree['id']
                audit = (cle, signature or entree.get('empreinte_sha256') or empreinte(entree.get('resume', '')))
                if audit in vus:
                    self.doublons_existants.append((vus[audit], entree['id'], fichier.name))
                vus[audit] = entree['id']
        for fichier in (racine / 'captures' / 'collecte').glob('INT-*.json'):
            self.ids.add(fichier.stem)

    def nouvelle_entree(self, source, document, correspondances, references, classification='avis_national'):
        url = normaliser_url_cti(document['url'])
        cle = document.get('cle_document', url)
        signature = empreinte({'titre': document['titre'].strip(),
                              'texte': re.sub(r'\s+', ' ', document['texte']).strip(),
                              'date_publication': document.get('date'),
                              'enrichissement_internetdb': document.get('internetdb')})
        if signature in self.versions.get(cle, set()) or signature == references.get(cle):
            return None
        if cle in self.anciens and cle not in references:
            # Première relecture d'une ancienne fiche : référence, sans doublon de migration.
            references[cle] = signature
            return None
        prefixe = 'HIST' if classification == 'avis_national' else 'OSINT'
        for _ in range(len(self.ids) + 1):
            self.compteurs[prefixe] = self.compteurs.get(prefixe, 0) + 1
            identifiant = f'INT-{prefixe}-{DATE_TAG}-{self.compteurs[prefixe]:03d}'
            if identifiant not in self.ids:
                break
        self.ids.add(identifiant)
        maintenant = datetime.now().astimezone().isoformat(timespec='seconds')
        texte = nettoyer(document['texte'])
        cves = sorted(set(re.findall(r'\bCVE-\d{4}-\d{4,}\b', texte.upper())))
        mots = sorted(set(m for c in correspondances for m in c['mots']), key=lambda mot: (normaliser(mot), mot))
        entree = {
            'id': identifiant, 'statut': 'RÉEL', 'niveau': 'secteur',
            'famille_source': source.get('famille', 'institutionnel'),
            'source_nom': source['nom'], 'source_url': url, 'capture': None,
            'date_collecte': maintenant, 'collecte_par': 'Yazid KABRE',
            'resume': nettoyer(document['titre'] + '. ' + texte)[:500],
            'titre': nettoyer(document['titre']), 'client_concerne': None,
            'actif_concerne': None, 'iocs': document.get('iocs', []),
            'cotation_amiraute': source.get('cotation', 'C3'), 'tlp': 'TLP:CLEAR',
            'score': None, 'hypothese_liee': None,
            'cotation_statut': 'proposée, à valider par un analyste',
            'pertinence_regionale': 'afrique', 'classification_geographique': classification,
            'mots_cles_declencheurs': mots, 'profils_correspondants': correspondances,
            'cle_document': cle, 'empreinte_contenu': signature,
            'date_publication': document.get('date'),
            'date_publication_statut': 'source' if document.get('date') else 'non_renseignee',
            'contenu_disponible': document.get('niveau_lecture', 'texte_html'),
            'preuve_incident_local': False,
        }
        if source.get('pays'):
            entree['pays_source'] = source['pays']
        if document.get('pays_mentions'):
            entree['pays_mentionnes'] = document['pays_mentions']
        if cves:
            entree['vulnerabilites'] = cves
        if cle in self.derniers:
            entree['mise_a_jour_de'] = self.derniers[cle]
        entree['empreinte_sha256'] = empreinte({'url': url, 'resume': entree['resume'],
                                               'iocs': entree['iocs'], 'vulnerabilites': cves})
        details = {'page_archive': document.get('page_archive'),
                   'date_publication_source': document.get('date_brute'),
                   'classification_geographique': classification,
                   'pays_source': source.get('pays'),
                   'profils_correspondants': correspondances,
                   'contenu_disponible': entree['contenu_disponible'],
                   'cisa_kev': document.get('cisa_kev', {}),
                   'internetdb': document.get('internetdb')}
        preuve = {'id': identifiant, 'source_nom': source['nom'], 'source_url': url,
                  'date_collecte': maintenant, 'empreinte_sha256': entree['empreinte_sha256'],
                  'empreinte_contenu': signature, 'resume_sanitise': entree['resume'],
                  'ioc_defang': [{'type': i['type'], 'valeur': defang(i['valeur'])} for i in entree['iocs']],
                  'details': details}
        chemin = self.racine / 'captures' / 'collecte' / (identifiant + '.json')
        ecrire_json(chemin, preuve)
        entree['capture'] = chemin.relative_to(self.racine).as_posix()
        self.preuves_creees.append(entree['capture'])
        self.versions.setdefault(cle, set()).add(signature)
        self.derniers[cle] = identifiant
        return entree


class Exporteur:
    def __init__(self, racine=RACINE):
        self.entrees = []
        self.chemin = racine / 'exports' / f'collecte_etendue_{EXECUTION}.json'

    def ajouter(self, entrees):
        if entrees:
            toutes = self.entrees + entrees
            ecrire_json(self.chemin, toutes)
            self.entrees = toutes


def charger_catalogue_kev(budget):
    source = CONFIG['kev']
    catalogue = recuperer(source['url'], budget, source.get('hotes_autorises')).json()
    if not isinstance(catalogue.get('vulnerabilities'), list):
        raise ValueError('Catalogue KEV non reconnu.')
    return {str(v['cveID']).upper(): {'date_ajout': v.get('dateAdded'),
            'fournisseur': v.get('vendorProject'), 'produit': v.get('product'),
            'rancon': v.get('knownRansomwareCampaignUse'), 'source_url': source['url']}
            for v in catalogue['vulnerabilities'] if v.get('cveID')}


def enrichir_kev(document, catalogue):
    cves = set(re.findall(r'\bCVE-\d{4}-\d{4,}\b', document['texte'].upper()))
    document['cisa_kev'] = {c: catalogue[c] for c in sorted(cves) if c in catalogue}


def date_archive(valeur):
    valeur = str(valeur or '').strip()
    iso = re.search(r'\b(\d{4})-(\d{2})-(\d{2})(?!\d)', valeur)
    chiffres = re.search(r'\b(\d{1,2})[/-](\d{1,2})[/-](\d{4})\b', valeur)
    mois = {
        'jan': 1, 'january': 1, 'janvier': 1, 'feb': 2, 'february': 2, 'fevrier': 2,
        'mar': 3, 'march': 3, 'mars': 3, 'apr': 4, 'april': 4, 'avril': 4,
        'may': 5, 'mai': 5, 'jun': 6, 'june': 6, 'juin': 6,
        'jul': 7, 'july': 7, 'juillet': 7, 'aug': 8, 'august': 8, 'aout': 8,
        'sep': 9, 'sept': 9, 'september': 9, 'septembre': 9,
        'oct': 10, 'october': 10, 'octobre': 10, 'nov': 11, 'november': 11, 'novembre': 11,
        'dec': 12, 'december': 12, 'decembre': 12,
    }
    texte = normaliser(valeur)
    noms = '|'.join(sorted(mois, key=len, reverse=True))
    fr = re.search(r'\b(\d{1,2})(?:er)?\s+(' + noms + r')\.?\s+(\d{4})\b', texte)
    en = re.search(r'\b(' + noms + r')\.?\s+(\d{1,2})(?:st|nd|rd|th)?[,]?\s+(\d{4})\b', texte)
    try:
        if iso:
            an, m, jour = map(int, iso.groups())
        elif chiffres:
            jour, m, an = map(int, chiffres.groups())
        elif fr:
            jour, m, an = int(fr[1]), mois[fr[2]], int(fr[3])
        elif en:
            jour, m, an = int(en[2]), mois[en[1]], int(en[3])
        else:
            return None
        return datetime(an, m, jour).date().isoformat()
    except ValueError:
        return None


def selection(bloc, selecteur):
    if selecteur == ':self':
        return bloc
    return bloc.select_one(selecteur) if selecteur else None


def texte_selection(bloc, selecteur):
    element = selection(bloc, selecteur)
    if element is None:
        return ''
    return element.get('datetime') or element.get('content') or element.get_text(' ', strip=True)


def lire_page_archive(source, contenu, url):
    page = BeautifulSoup(contenu, 'html.parser')
    blocs = page.select(source['liste'])
    if not blocs:
        raise ValueError('Structure de la liste non reconnue ; archive laissée ouverte.')
    elements, vus, exclus = [], set(), 0
    for bloc in blocs:
        lien = selection(bloc, source['lien'])
        titre = nettoyer(texte_selection(bloc, source['titre']))
        if lien is None or not titre or not lien.get('href'):
            continue
        adresse = normaliser_url_cti(urljoin(url, lien['href']))
        p = urlparse(adresse)
        if not url_autorisee(adresse, source['hotes']):
            exclus += 1
            continue
        piece_jointe = p.path.lower().endswith(('.pdf', '.doc', '.docx'))
        if source.get('chemin_article') and not piece_jointe and not re.search(source['chemin_article'], p.path):
            exclus += 1
            continue
        if adresse in vus:
            continue
        vus.add(adresse)
        date_brute = texte_selection(bloc, source.get('date'))
        elements.append({'url': adresse, 'titre': titre,
                         'texte': nettoyer(texte_selection(bloc, source.get('resume'))),
                         'date': date_archive(date_brute), 'date_brute': date_brute,
                         'page_archive': url, 'piece_jointe': piece_jointe})
    if not elements and not (exclus and source.get('relais_externes_possibles')):
        raise ValueError('Aucun lien exploitable dans les blocs détectés ; vérifier les sélecteurs.')
    mode = source['pagination']['mode']
    suivante = None
    if mode == 'pages':
        urls = source['pagination']['pages']
        index = next((i for i, item in enumerate(urls)
                      if normaliser_url_cti(item) == normaliser_url_cti(url)), None)
        if index is None:
            raise ValueError('Page absente de la pagination vérifiée.')
        if index + 1 < len(urls):
            suivante = urls[index + 1]
            if not any(normaliser_url_cti(urljoin(url, a['href'])) == normaliser_url_cti(suivante)
                       for a in page.select('a[href]')):
                raise ValueError('Lien vers la prochaine page vérifiée disparu.')
        elif not page.select_one(source['pagination']['conteneur']):
            raise ValueError('Pagination non reconnue ; fin non confirmée.')
    elif mode == 'suivant':
        prochain = selection(page, source['pagination']['suivant'])
        if prochain is not None and prochain.get('href') not in (None, '', '#'):
            suivante = normaliser_url_cti(urljoin(url, prochain['href']))
        elif not selection(page, source['pagination']['conteneur']):
            raise ValueError('Pagination absente ; fin non confirmée.')
    elif mode != 'inline':
        raise ValueError('Mode de pagination inconnu.')
    if suivante and (not url_autorisee(suivante, source['hotes'])
                    or normaliser_url_cti(suivante) == normaliser_url_cti(url)):
        raise ValueError('Pagination circulaire ou hors domaine.')
    return {'elements': elements, 'suivante': suivante, 'fin_prouvee': suivante is None,
            'liens_externes_ignores': exclus, 'blocs_lus': len(blocs)}


def lire_document_archive(source, element, budget):
    document = dict(element)
    if source.get('notice_seulement') or element.get('piece_jointe'):
        document['texte'] = document['titre'] + ' ' + document.get('texte', '')
        document['niveau_lecture'] = 'notice_seulement_piece_jointe_non_analysee'
        return document
    rep = recuperer(element['url'], budget, source['hotes'])
    if 'text/html' not in rep.headers.get('Content-Type', '').lower():
        raise ValueError('Document non HTML : extraction non effectuée.')
    page = BeautifulSoup(rep.content, 'html.parser')
    corps = selection(page, source.get('corps'))
    if corps is None:
        raise ValueError('Corps du bulletin non reconnu.')
    date_brute = texte_selection(page, source.get('date_detail'))
    if date_archive(date_brute):
        document['date'] = date_archive(date_brute)
        document['date_brute'] = date_brute
    for parasite in corps.select('script, style, nav, footer, .sharedaddy, .post-navigation, .related-posts, .related-articles'):
        parasite.decompose()
    texte = nettoyer(corps.get_text(' ', strip=True))
    if len(texte) < 40:
        document['niveau_lecture'] = 'notice_seulement_contenu_insuffisant'
    else:
        document['niveau_lecture'] = 'texte_html'
    document['texte'] = texte or document['titre']
    return document


def nouvel_etat_source(source, url=None, lots=0):
    return {'url': url or source['url'], 'elements': [], 'position': 0,
            'page_chargee': False, 'suivante': None, 'fin_prouvee': False,
            'pages_vues': [], 'empreintes_pages': [], 'historique_termine': False,
            'lots_traites': lots, 'documents_examines': 0, 'erreurs_documents': {},
            'date_fin': None, 'derniere_veille': None, 'reprendre_apres': 0}


def migrer_checkpoint(etat, sources):
    if not isinstance(etat, dict) or not isinstance(etat.get('sources'), dict):
        raise ValueError('Checkpoint invalide ; aucune réinitialisation automatique.')
    if etat.get('version') not in (1, 2):
        raise ValueError('Version de checkpoint inconnue.')
    if etat['version'] == 1:
        nouveaux = {}
        for source in sources:
            ancien = etat['sources'].get(source['id'], {})
            url = ancien.get('url') or source['url']
            if not url_autorisee(url, source['hotes']):
                raise ValueError('URL de reprise hors domaine : ' + source['id'])
            nouveaux[source['id']] = nouvel_etat_source(source, url, ancien.get('lots_traites', 0))
            nouveaux[source['id']]['migration_v1'] = {
                'url': url, 'offset_ancien': ancien.get('offset', 0), 'termine_ancien': ancien.get('termine', False)}
        etat = {'version': 2, 'sources': nouveaux, 'references_anciennes': {},
                'rotation': 0, 'migration': 'Relecture de la page courante sans supprimer les exports.'}
    etat.setdefault('references_anciennes', {})
    etat.setdefault('rotation', 0)
    for source in sources:
        etat['sources'].setdefault(source['id'], nouvel_etat_source(source))
        ancien = etat['sources'][source['id']]
        for cle, valeur in nouvel_etat_source(source).items():
            ancien.setdefault(cle, copy.deepcopy(valeur))
        if not isinstance(ancien['elements'], list) or not 0 <= ancien['position'] <= len(ancien['elements']):
            raise ValueError('File de reprise invalide : ' + source['id'])
    return etat


def charger_checkpoint(sources, racine=RACINE):
    chemin = racine / 'reports' / 'collecte_historique_checkpoint.json'
    if chemin.exists():
        etat = json.loads(chemin.read_text(encoding='utf-8-sig'))
        if etat.get('version') == 1:
            copie = Path(tempfile.gettempdir()) / ('PIC_checkpoint_avant_v2_' + EXECUTION + '.json')
            copie.write_bytes(chemin.read_bytes())
            print('Ancien checkpoint sauvegardé : ' + str(copie), flush=True)
    else:
        etat = {'version': 2, 'sources': {}}
    return migrer_checkpoint(etat, sources), chemin


def preparer_page(source, suivi, budget, chemin, etat):
    if suivi['page_chargee']:
        return
    rep = recuperer(suivi['url'], budget, source['hotes'])
    page = lire_page_archive(source, rep.content, suivi['url'])
    signature = empreinte([e['url'] for e in page['elements']])
    if page['elements'] and signature in suivi['empreintes_pages']:
        raise ValueError('Page répétée : la source est arrêtée pour éviter une boucle.')
    if normaliser_url_cti(suivi['url']) in suivi['pages_vues']:
        raise ValueError('URL de pagination déjà parcourue.')
    suivi.update({'elements': page['elements'], 'position': 0, 'page_chargee': True,
                  'suivante': page['suivante'], 'fin_prouvee': page['fin_prouvee']})
    suivi['empreintes_pages'].append(signature)
    suivi['pages_vues'].append(normaliser_url_cti(suivi['url']))
    ecrire_json(chemin, etat)


def traiter_lot(source, suivi, etat, chemin, registre, exporteur, criteres, catalogue, budget):
    preparer_page(source, suivi, budget, chemin, etat)
    travail = copy.deepcopy(suivi)
    references = dict(etat['references_anciennes'])
    nouvelles, comptes = [], {'examines': 0, 'retenus': 0, 'doublons': 0, 'hors_profil': 0, 'erreurs': 0}
    arret = None
    limite = CONFIG['historique']['elements_par_lot']
    for element in travail['elements'][travail['position']:travail['position'] + limite]:
        try:
            budget.verifier()
            document = lire_document_archive(source, element, budget)
            correspondances = correspondances_profils(document['titre'] + ' ' + document['texte'], criteres)
            if correspondances:
                enrichir_kev(document, catalogue)
                entree = registre.nouvelle_entree(source, document, correspondances, references)
                if entree:
                    nouvelles.append(entree)
                    comptes['retenus'] += 1
                else:
                    comptes['doublons'] += 1
            else:
                comptes['hors_profil'] += 1
        except (FinBudget, SourceDifferee) as erreur:
            arret = erreur
            if isinstance(erreur, SourceDifferee):
                travail['reprendre_apres'] = time.time() + erreur.secondes
            break
        except (requests.RequestException, ValueError) as erreur:
            travail['erreurs_documents'][element['url']] = {
                'element': element, 'erreur': str(erreur), 'tentatives': 1, 'execution': EXECUTION}
            comptes['erreurs'] += 1
        travail['position'] += 1
        travail['documents_examines'] += 1
        comptes['examines'] += 1
    # Le curseur est publié seulement après l'export. Un arrêt entre les deux est dédupliqué à la reprise.
    exporteur.ajouter(nouvelles)
    if travail['position'] >= len(travail['elements']):
        if travail['suivante']:
            travail.update({'url': travail['suivante'], 'elements': [], 'position': 0, 'page_chargee': False})
        elif travail['fin_prouvee']:
            travail['historique_termine'] = True
            travail['date_fin'] = datetime.now(timezone.utc).isoformat()
        else:
            raise ValueError('La fin de cette archive ne peut pas être confirmée.')
    travail['lots_traites'] += 1
    etat['sources'][source['id']] = travail
    etat['references_anciennes'] = references
    ecrire_json(chemin, etat)
    if arret:
        raise arret
    return comptes


def revoir_recents(source, suivi, etat, chemin, registre, exporteur, criteres, catalogue, budget):
    aujourd_hui = datetime.now(timezone.utc).date().isoformat()
    if suivi.get('derniere_veille') == aujourd_hui:
        return
    rep = recuperer(source['url'], budget, source['hotes'])
    page = lire_page_archive(source, rep.content, source['url'])
    candidats = sorted(page['elements'], key=lambda e: e.get('date') or '', reverse=True)
    nouvelles = []
    references = dict(etat['references_anciennes'])
    interruption = None
    try:
        for element in candidats[:CONFIG['historique']['recents_par_source']]:
            budget.verifier()
            try:
                doc = lire_document_archive(source, element, budget)
                correspondances = correspondances_profils(doc['titre'] + ' ' + doc['texte'], criteres)
                if correspondances:
                    enrichir_kev(doc, catalogue)
                    entree = registre.nouvelle_entree(source, doc, correspondances, references)
                    if entree:
                        nouvelles.append(entree)
            except (requests.RequestException, ValueError) as erreur:
                suivi['erreurs_documents'].setdefault(element['url'], {
                    'element': element, 'erreur': str(erreur), 'tentatives': 1, 'execution': EXECUTION})
    except (FinBudget, SourceDifferee) as erreur:
        interruption = erreur
    exporteur.ajouter(nouvelles)
    etat['references_anciennes'] = references
    if interruption is None:
        suivi['derniere_veille'] = aujourd_hui
    ecrire_json(chemin, etat)
    if interruption:
        raise interruption


def reprendre_erreurs(source, suivi, etat, chemin, registre, exporteur, criteres, catalogue, budget):
    references = dict(etat['references_anciennes'])
    nouvelles, resolues = [], []
    try:
        eligibles = [(url, echec) for url, echec in suivi['erreurs_documents'].items()
                     if echec['execution'] != EXECUTION and echec['tentatives'] < 3]
        for url, echec in eligibles[:CONFIG['historique']['erreurs_a_reprendre']]:
            budget.verifier()
            try:
                doc = lire_document_archive(source, echec['element'], budget)
                correspondances = correspondances_profils(doc['titre'] + ' ' + doc['texte'], criteres)
                if correspondances:
                    enrichir_kev(doc, catalogue)
                    entree = registre.nouvelle_entree(source, doc, correspondances, references)
                    if entree:
                        nouvelles.append(entree)
                resolues.append(url)
            except (requests.RequestException, ValueError) as erreur:
                echec.update({'tentatives': echec['tentatives'] + 1, 'execution': EXECUTION, 'erreur': str(erreur)})
    finally:
        exporteur.ajouter(nouvelles)
        for url in resolues:
            del suivi['erreurs_documents'][url]
        etat['references_anciennes'] = references
        ecrire_json(chemin, etat)


def collecter_archives(sources, etat, chemin, registre, exporteur, criteres, catalogue, budget, bilan):
    if not sources:
        return
    rotation = etat.get('rotation', 0) % len(sources)
    ordre = sources[rotation:] + sources[:rotation]
    suspendues = set()
    for tour in range(CONFIG['historique']['lots_max_par_source']):
        for source in ordre:
            budget.verifier()
            identifiant = source['id']
            suivi = etat['sources'][identifiant]
            if identifiant in suspendues or time.time() < suivi.get('reprendre_apres', 0):
                continue
            etat['rotation'] = (sources.index(source) + 1) % len(sources)
            try:
                if tour == 0:
                    reprendre_erreurs(source, suivi, etat, chemin, registre, exporteur, criteres, catalogue, budget)
                    # La veille récente ne modifie jamais le curseur de l'historique.
                    revoir_recents(source, suivi, etat, chemin, registre, exporteur, criteres, catalogue, budget)
                    if suivi['historique_termine'] and suivi.get('date_fin'):
                        age = datetime.now(timezone.utc) - datetime.fromisoformat(suivi['date_fin'])
                        if age.days >= CONFIG['historique']['revision_complete_jours']:
                            nouveau = nouvel_etat_source(source, lots=suivi['lots_traites'])
                            nouveau['erreurs_documents'] = suivi['erreurs_documents']
                            nouveau['derniere_veille'] = suivi['derniere_veille']
                            etat['sources'][identifiant] = suivi = nouveau
                if not suivi['historique_termine']:
                    stats = traiter_lot(source, suivi, etat, chemin, registre, exporteur, criteres, catalogue, budget)
                    bilan.setdefault(identifiant, {'nom': source['nom'], 'examines': 0, 'retenus': 0,
                        'doublons': 0, 'hors_profil': 0, 'erreurs': 0})
                    for cle, valeur in stats.items():
                        bilan[identifiant][cle] += valeur
                    print(f"{source['nom']} : {stats['examines']} examinés, {stats['retenus']} fiches, "
                          f"{stats['doublons']} déjà connues, {stats['erreurs']} erreurs.", flush=True)
            except SourceDifferee as erreur:
                etat['sources'][identifiant]['reprendre_apres'] = time.time() + erreur.secondes
                etat['sources'][identifiant]['derniere_erreur'] = str(erreur)
                suspendues.add(identifiant)
                print(f"{source['nom']} : {erreur}", flush=True)
            except (requests.RequestException, ValueError) as erreur:
                etat['sources'][identifiant]['derniere_erreur'] = str(erreur)
                suspendues.add(identifiant)
                print(f"{source['nom']} : {erreur} Reprise conservée.", flush=True)
            ecrire_json(chemin, etat)


def lire_flux(contenu):
    racine = ET.fromstring(contenu)
    elements = racine.findall('.//item')
    if not elements:
        elements = racine.findall('.//' + ATOM + 'entry')
    articles = []
    for element in elements:
        titre = element.findtext('title') or element.findtext(ATOM + 'title') or ''
        lien = element.findtext('link') or ''
        if not lien:
            liens = element.findall(ATOM + 'link')
            lien = next((b.get('href', '') for b in liens if b.get('rel', 'alternate') == 'alternate'), '')
        texte = (element.findtext('description') or element.findtext(ATOM + 'summary')
                 or element.findtext('{http://purl.org/rss/1.0/modules/content/}encoded')
                 or element.findtext(ATOM + 'content') or '')
        date_brute = element.findtext('pubDate') or element.findtext(ATOM + 'published') or ''
        date = date_archive(date_brute)
        if not date and date_brute:
            try:
                date = parsedate_to_datetime(date_brute).date().isoformat()
            except (TypeError, ValueError):
                pass
        if titre and urlparse(lien).scheme in ('http', 'https'):
            articles.append({'url': lien, 'titre': nettoyer(titre), 'texte': nettoyer(texte),
                             'date': date, 'date_brute': date_brute, 'niveau_lecture': 'extrait_flux'})
    return articles


def collecter_rss(flux, registre, exporteur, criteres, catalogue, budget, references):
    articles = lire_flux(recuperer(flux['url'], budget, flux.get('hotes_autorises')).content)
    nouvelles, pertinents = [], 0
    for doc in articles:
        texte = doc['titre'] + ' ' + doc['texte']
        pays, indices = correspondance_afrique(texte)
        correspondances = correspondances_profils(texte, criteres)
        if not indices or not correspondances:
            continue
        doc['pays_mentions'] = pays
        enrichir_kev(doc, catalogue)
        entree = registre.nouvelle_entree(flux, doc, correspondances, references,
                                         classification='publication_africaine_a_qualifier')
        pertinents += 1
        if entree:
            nouvelles.append(entree)
        if pertinents >= CONFIG['plafonds']['rss_par_flux']:
            break
    exporteur.ajouter(nouvelles)
    return len(articles), len(nouvelles)


def enrichir_internetdb(hote, budget):
    adresses = sorted(set(info[4][0] for info in socket.getaddrinfo(
        hote, None, family=socket.AF_INET, type=socket.SOCK_STREAM)))
    for adresse in adresses:
        if not ipaddress.ip_address(adresse).is_global:
            continue
        source = CONFIG['internetdb']
        try:
            donnees = recuperer(source['url'].rstrip('/') + '/' + adresse, budget).json()
        except requests.HTTPError as erreur:
            if erreur.response.status_code == 404:
                return None
            raise
        return {'source_url': source['url'].rstrip('/') + '/' + adresse,
                'ip': adresse, 'ports': sorted(donnees.get('ports') or []),
                'cve': sorted(donnees.get('vulns') or []), 'tags': sorted(donnees.get('tags') or []),
                'geolocalisation_non_verifiee': True}
    return None


def collecter_indicateurs(profils, registre, exporteur, budget, references):
    domaines = {}
    for profil in profils:
        if profil.get('fictive'):
            continue
        for domaine in extraire_textes(profil.get('domaines')):
            hote = domaine.casefold().strip().rstrip('.')
            if any(hote.endswith('.' + tld) for tld in CONFIG['tld_afrique']):
                domaines[hote] = profil
    if not domaines:
        return {'nom': 'OpenPhish / InternetDB', 'etat': 'aucun_domaine_reel_de_profil',
                'note': 'Les profils fictifs ne prouvent pas le secteur d’un IOC public.'}
    source = CONFIG['flux_cti']
    rep = recuperer(source['url'], budget, source.get('hotes_autorises'))
    nouvelles, lus, enrichissements = [], 0, {}
    for url in rep.text.splitlines():
        url = url.strip()
        hote = (urlparse(url).hostname or '').casefold()
        profil = next((p for d, p in domaines.items() if hote == d or hote.endswith('.' + d)), None)
        if not profil:
            continue
        lus += 1
        doc = {'url': source['url'], 'titre': 'URL signalée par OpenPhish', 'date': None,
               'texte': 'Signalement du domaine ' + hote + ' : ' + defang(url),
               'cle_document': 'ioc:' + empreinte([('url', normaliser_url_cti(url))]),
               'niveau_lecture': 'indicateur_flux', 'iocs': [{'type': 'url', 'valeur': url}]}
        if hote not in enrichissements and len(enrichissements) < CONFIG['internetdb']['plafond']:
            try:
                enrichissements[hote] = enrichir_internetdb(hote, budget)
            except (requests.RequestException, OSError, ValueError, SourceDifferee):
                enrichissements[hote] = None
        doc['internetdb'] = enrichissements.get(hote)
        correspondances = [{'profil': profil['_fichier'], 'secteur': profil['secteur'], 'mots': [hote]}]
        entree = registre.nouvelle_entree(source, doc, correspondances, references, 'indicateur_a_qualifier')
        if entree:
            nouvelles.append(entree)
            exporteur.ajouter([entree])
        if lus >= CONFIG['plafonds']['openphish']:
            break
    return {'nom': 'OpenPhish', 'examines': lus, 'retenus': len(nouvelles)}


def collecter_telegram(profils, registre, exporteur, criteres, catalogue, budget, references):
    reglages = CONFIG['telegram']
    if not reglages.get('actif') or CONFIG['plafonds']['telegram_par_canal'] <= 0:
        return
    for canal in reglages.get('canaux', []):
        nouvelles = []
        crees = 0
        source = {'nom': 'Telegram public (' + canal['nom'] + ')', 'famille': 'telegram', 'cotation': canal['cotation']}
        for requete in reglages.get('requetes', []):
            avant, pages_vues = None, set()
            for _ in range(reglages.get('pages_max', 1)):
                url = 'https://t.me/s/' + canal['canal'] + '?q=' + quote_plus(requete)
                if avant is not None:
                    url += '&before=' + str(avant)
                if url in pages_vues:
                    break
                pages_vues.add(url)
                page = BeautifulSoup(recuperer(url, budget).content, 'html.parser')
                numeros = []
                for bloc in page.select('div.tgme_widget_message[data-post]'):
                    texte = bloc.select_one('.tgme_widget_message_text')
                    lien = bloc.select_one('a.tgme_widget_message_date')
                    try:
                        numero = int(bloc['data-post'].rsplit('/', 1)[1])
                    except (KeyError, ValueError, IndexError):
                        continue
                    numeros.append(numero)
                    if texte is None or lien is None:
                        continue
                    texte = nettoyer(texte.get_text(' ', strip=True))
                    pays, indices = correspondance_afrique(texte)
                    correspondances = correspondances_profils(texte, criteres)
                    if not indices or not correspondances:
                        continue
                    date_brute = texte_selection(lien, 'time')
                    doc = {'url': lien['href'], 'titre': 'Publication publique de ' + canal['nom'],
                           'texte': texte, 'date': date_archive(date_brute), 'date_brute': date_brute,
                           'pays_mentions': pays, 'niveau_lecture': 'publication_telegram'}
                    enrichir_kev(doc, catalogue)
                    entree = registre.nouvelle_entree(source, doc, correspondances, references, 'signalement_a_verifier')
                    if entree:
                        nouvelles.append(entree)
                        crees += 1
                    if crees >= CONFIG['plafonds']['telegram_par_canal']:
                        break
                exporteur.ajouter(nouvelles)
                nouvelles = []
                if crees >= CONFIG['plafonds']['telegram_par_canal']:
                    break
                if not numeros or (avant is not None and min(numeros) >= avant):
                    break
                avant = min(numeros)
            if crees >= CONFIG['plafonds']['telegram_par_canal']:
                break


def sources_actives():
    return [s for s in CONFIG['historique']['sources'] if s.get('actif', True)]


def verifier_config():
    for cle in ('duree_max_secondes', 'requetes_max', 'timeout_secondes', 'tentatives_http', 'reponse_max_octets'):
        if not isinstance(CONFIG['collecte'].get(cle), (int, float)) or CONFIG['collecte'][cle] <= 0:
            raise ValueError('Limite positive obligatoire : collecte.' + cle)
    if CONFIG['collecte']['duree_max_secondes'] > 43200:
        raise ValueError('La durée d’une exécution ne doit pas dépasser douze heures.')
    for cle in ('elements_par_lot', 'lots_max_par_source', 'recents_par_source', 'revision_complete_jours'):
        if not isinstance(CONFIG['historique'].get(cle), int) or CONFIG['historique'][cle] <= 0:
            raise ValueError('Entier positif obligatoire : historique.' + cle)
    ids = set()
    for source in CONFIG['historique']['sources']:
        if source['id'] in ids:
            raise ValueError('ID de source répété : ' + source['id'])
        ids.add(source['id'])
        if not source.get('actif', True):
            continue
        if source.get('pays') not in CONFIG['pays'] or not url_autorisee(source['url'], source['hotes']):
            raise ValueError('Source hors périmètre : ' + source['id'])
        for cle in ('liste', 'lien', 'titre', 'pagination'):
            if not source.get(cle):
                raise ValueError('Source incomplète : ' + source['id'] + ' / ' + cle)


def ecrire_bilan(registre, exporteur, etat, bilan, erreurs, budget, raison, racine=RACINE):
    details = []
    actifs = set()
    comptes = {}
    for entree in exporteur.entrees:
        nom = entree['source_nom']
        comptes[nom] = comptes.get(nom, 0) + 1
    for source in CONFIG['historique']['sources']:
        if not source.get('actif', True):
            details.append({'id': source['id'], 'pays': source['pays'], 'etat': 'non_activee',
                            'motif': source.get('note'), 'url': source['url']})
            continue
        actifs.add(source['pays'])
        suivi = etat['sources'].get(source['id'], {})
        echecs = suivi.get('erreurs_documents', {})
        details.append({'id': source['id'], 'pays': source['pays'], 'url': suivi.get('url'),
            'position': suivi.get('position'), 'elements_en_file': len(suivi.get('elements', [])),
            'lots_traites': suivi.get('lots_traites'), 'historique_parcouru': suivi.get('historique_termine'),
            'erreurs_documents': len(echecs), 'derniere_erreur': suivi.get('derniere_erreur'),
            'lecture': 'notices' if source.get('notice_seulement') else 'texte_html',
            'nouvelles_fiches': comptes.get(source['nom'], 0)})
        bilan.setdefault(source['id'], {'nom': source['nom']})
    for item in bilan.values():
        item['retenus'] = comptes.get(item['nom'], 0)
        item['resultat'] = item['retenus']
    rapport = {'version_collecteur': VERSION, 'date_execution': HORODATAGE, 'raison_arret': raison,
        'elements_uniques_collectes': len(exporteur.entrees),
        'export_fiches': exporteur.chemin.name if exporteur.entrees else None,
        'requetes_http': budget.requetes, 'octets_recus': budget.octets,
        'sources': list(bilan.values()), 'archives': details, 'erreurs': erreurs,
        'pays_sans_archive_active': sorted(set(CONFIG['pays']) - actifs),
        'doublons_anciens_a_examiner': registre.doublons_existants,
        'note': 'Le périmètre inclut toute l’Afrique. Une source non intégrée n’est pas une preuve d’absence d’archive. '
                'Un avis national n’est pas la preuve d’un incident local. Le nombre de fiches dépend du contenu pertinent.'}
    chemin = racine / 'reports' / f'bilan_collecte_{EXECUTION}.json'
    ecrire_json(chemin, rapport)
    print(f'Export : {len(exporteur.entrees)} nouvelle(s) fiche(s).', flush=True)
    if exporteur.entrees:
        print(str(exporteur.chemin.relative_to(racine)), flush=True)
        if racine == RACINE:
            ajouter_au_journal(exporteur.chemin,
                [(v.get('nom', ''), v.get('retenus', 0)) for v in bilan.values()], len(exporteur.entrees))
    print(f'Bilan : {chemin.relative_to(racine)}', flush=True)


def collecter_recent(profils, registre, exporteur, criteres, catalogue, budget, etat, chemin, bilan, erreurs):
    try:
        bilan['indicateurs'] = collecter_indicateurs(profils, registre, exporteur, budget, etat['references_anciennes'])
    except (requests.RequestException, ValueError, SourceDifferee) as erreur:
        erreurs.append('OpenPhish : ' + str(erreur))
    flux = CONFIG['flux_rss']
    debut = etat.get('rotation_rss', 0) % max(1, len(flux))
    for i in range(len(flux)):
        budget.verifier()
        source = flux[(debut + i) % len(flux)]
        etat['rotation_rss'] = (debut + i + 1) % len(flux)
        try:
            lus, gardes = collecter_rss(source, registre, exporteur, criteres, catalogue, budget, etat['references_anciennes'])
            bilan[source['nom']] = {'nom': source['nom'], 'examines': lus, 'retenus': gardes}
            print(f"{source['nom']} : {gardes} nouvelle(s) fiche(s).", flush=True)
        except (requests.RequestException, ValueError, ET.ParseError, SourceDifferee) as erreur:
            erreurs.append(source['nom'] + ' : ' + str(erreur))
        ecrire_json(chemin, etat)
    try:
        collecter_telegram(profils, registre, exporteur, criteres, catalogue, budget, etat['references_anciennes'])
    except (requests.RequestException, ValueError, SourceDifferee) as erreur:
        erreurs.append('Telegram : ' + str(erreur))


def _executer_collecte(mode, secondes, requetes):
    verifier_config()
    budget = Budget(secondes, requetes)
    profils = lire_profils()
    criteres = criteres_des_profils(profils)
    sources = sources_actives()
    registre = Registre()
    exporteur = Exporteur()
    etat, chemin = charger_checkpoint(sources)
    signature_profils = empreinte(criteres)
    if etat.get('signature_profils') not in (None, signature_profils):
        # De nouveaux critères peuvent rendre pertinentes des pages déjà parcourues.
        for source in sources:
            ancien = etat['sources'][source['id']]
            etat['sources'][source['id']] = nouvel_etat_source(source, lots=ancien['lots_traites'])
            etat['sources'][source['id']]['erreurs_documents'] = ancien['erreurs_documents']
        print('Critères des profils modifiés : archives à réexaminer, anciennes fiches conservées.', flush=True)
    etat['signature_profils'] = signature_profils
    bilan, erreurs, raison, catalogue = {}, [], 'lots_prévus_terminés', {}
    ecrire_json(chemin, etat)
    print(f'Afrique entière | {len(profils)} profils | {len(sources)} archives actives | '
          f'limite {secondes // 60} min / {requetes} requêtes.', flush=True)
    try:
        try:
            catalogue = charger_catalogue_kev(budget)
            print(f'CISA KEV : {len(catalogue)} CVE disponibles pour enrichissement.', flush=True)
        except (requests.RequestException, ValueError, SourceDifferee) as erreur:
            erreurs.append('CISA KEV : ' + str(erreur))
            print('KEV indisponible : poursuite sans enrichissement.', flush=True)
        if mode != 'historique':
            fin_globale, maximum_global = budget.fin, budget.maximum
            avec_archives = mode == 'quotidien' and CONFIG['historique'].get('actif')
            if avec_archives:
                budget.fin = min(fin_globale, time.monotonic() + max(1, secondes // 4))
                budget.maximum = min(maximum_global, budget.requetes + max(1, requetes // 4))
            try:
                collecter_recent(profils, registre, exporteur, criteres, catalogue, budget, etat, chemin, bilan, erreurs)
            except FinBudget:
                if not avec_archives:
                    raise
                print('Budget de veille atteint ; passage aux archives.', flush=True)
            finally:
                budget.fin, budget.maximum = fin_globale, maximum_global
        if mode == 'historique' or (mode == 'quotidien' and CONFIG['historique'].get('actif')):
            collecter_archives(sources, etat, chemin, registre, exporteur, criteres, catalogue, budget, bilan)
    except FinBudget as erreur:
        raison = str(erreur)
        print(raison + ' Reprise au prochain lancement.', flush=True)
    except KeyboardInterrupt:
        raison = 'interruption_utilisateur'
        print('Interruption demandée. Les lots sauvegardés sont conservés.', flush=True)
    except Exception as erreur:
        raison = 'echec_execution'
        erreurs.append(type(erreur).__name__ + ' : ' + str(erreur))
        raise
    finally:
        # Les lots déjà exportés restent utilisables même si la dernière source échoue.
        ecrire_bilan(registre, exporteur, etat, bilan, erreurs, budget, raison)


@contextmanager
def verrou_collecte(racine=RACINE):
    chemin = racine / '.collecte_cti.lock'
    with chemin.open('a+b') as verrou:
        verrou.seek(0, 2)
        if verrou.tell() == 0:
            verrou.write(b'0')
            verrou.flush()
        verrou.seek(0)
        try:
            if sys.platform == 'win32':
                import msvcrt
                msvcrt.locking(verrou.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(verrou.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise SystemExit('Une collecte est déjà en cours. Aucun second lancement.')
        try:
            yield
        finally:
            verrou.seek(0)
            if sys.platform == 'win32':
                msvcrt.locking(verrou.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(verrou.fileno(), fcntl.LOCK_UN)


def afficher_etat():
    chemin = RACINE / 'reports' / 'collecte_historique_checkpoint.json'
    etat = json.loads(chemin.read_text(encoding='utf-8-sig')) if chemin.exists() else {'sources': {}}
    print(f'Collecteur {VERSION} | Afrique entière | {len(sources_actives())} archives actives')
    for source in CONFIG['historique']['sources']:
        if not source.get('actif', True):
            print(f"{source['id']} : non activée — {source.get('note', '')}")
            continue
        suivi = etat['sources'].get(source['id'], {})
        print(f"{source['id']} : lots={suivi.get('lots_traites', 0)}, "
              f"position={suivi.get('position', suivi.get('offset', 0))}, "
              f"parcourue={suivi.get('historique_termine', suivi.get('termine', False))}, "
              f"erreurs={len(suivi.get('erreurs_documents', {}))}")


def self_test():
    verifier_config()
    profils = lire_profils()
    criteres = criteres_des_profils(profils)
    assert normaliser_url_cti('HTTPS://Example.COM:443/avis?utm_source=test&id=7#x') == 'https://example.com/avis?id=7'
    assert normaliser_ioc('ip', '2001:0db8::1') == '2001:db8::1'
    assert date_archive('29 décembre 2026') == '2026-12-29'
    assert date_archive('Oct 22, 2026 09:17') == '2026-10-22'
    assert date_archive('2026-12-29T13:45:00+00:00') == '2026-12-29'
    assert date_archive('31/02/2020') is None
    assert 'NG' in correspondance_afrique('Nigerian telecom operator')[0]
    assert 'NE' not in correspondance_afrique('Nigerian telecom operator')[0]
    assert not correspondance_afrique('Papua New Guinea mobile network')[0]
    assert set(correspondance_afrique('South Sudan')[0]) == {'SS'}
    assert correspondances_profils('Ubuntu security advisory', criteres)
    etat = {'version': 1, 'sources': {
        'BJ': {'url': 'https://csirt.bj/category/alertes-et-avis/page/4/', 'offset': 0, 'lots_traites': 3, 'termine': False},
        'MA': {'url': 'https://www.dgssi.gov.ma/fr/bulletins/', 'offset': 60, 'lots_traites': 3, 'termine': True}}}
    migre = migrer_checkpoint(etat, sources_actives())
    assert migre['sources']['BJ']['url'].endswith('/page/4/')
    assert not migre['sources']['MA']['historique_termine']
    with tempfile.TemporaryDirectory(prefix='pic_selftest_') as repertoire:
        racine = Path(repertoire)
        source = {'nom': 'Source de test locale', 'pays': 'MA', 'cotation': 'B2'}
        doc = {'url': 'https://example.com/a', 'titre': 'Test local',
               'texte': 'Ubuntu ' + ('x' * 700) + ' CVE-2020-1234', 'date': '2020-01-01'}
        registre = Registre(racine)
        entree = registre.nouvelle_entree(source, doc, [], {})
        exporteur = Exporteur(racine)
        exporteur.ajouter([entree])
        repris = Registre(racine)
        assert repris.nouvelle_entree(source, doc, [], {}) is None
        second = dict(doc, url='https://example.com/b')
        assert repris.nouvelle_entree(source, second, [], {}) is not None
        change = dict(doc, texte=doc['texte'] + ' correction')
        assert repris.nouvelle_entree(source, change, [], {})['mise_a_jour_de'] == entree['id']
        assert len(list((racine/'exports').glob('*.json'))) == 1
    try:
        Budget(10, 0).verifier()
    except FinBudget:
        pass
    else:
        raise AssertionError('La limite de requêtes ne fonctionne pas.')
    print('TEST LOCAL RÉUSSI — aucun accès réseau ; essais de reprise et déduplication en dossier temporaire.')
    print(f'{len(profils)} profils | {len(sources_actives())} archives actives | Afrique entière')
    print('Sans option : veille récente + historique ; --historique : archives seulement.')


def main(mode, secondes, requetes):
    with verrou_collecte():
        contexte = multiprocessing.get_context('spawn')
        processus = contexte.Process(target=_executer_collecte, args=(mode, secondes, requetes))
        processus.start()
        try:
            processus.join(secondes + 5)
        except KeyboardInterrupt:
            processus.join(2)
        if processus.is_alive():
            processus.terminate()
            processus.join(5)
            if processus.is_alive():
                processus.kill()
                processus.join(5)
            print('Arrêt contrôlé : durée maximale ou interruption. Les lots validés et le checkpoint sont conservés.')
            return
        if processus.exitcode:
            raise SystemExit(processus.exitcode)


def point_entree():
    analyseur = argparse.ArgumentParser(description='Collecte CTI africaine, veille et archives avec reprise.')
    actions = analyseur.add_mutually_exclusive_group()
    actions.add_argument('--self-test', action='store_true', help='Essais locaux, sans réseau.')
    actions.add_argument('--historique', action='store_true', help='Archives seules, reprise du checkpoint.')
    actions.add_argument('--sans-historique', action='store_true', help='Veille récente seulement.')
    actions.add_argument('--etat', action='store_true', help='Afficher la progression, sans réseau.')
    actions.add_argument('--audit', action='store_true', help='Contrôler les exports existants, sans les modifier.')
    actions.add_argument('--installer-tache', action='store_true')
    actions.add_argument('--supprimer-tache', action='store_true')
    analyseur.add_argument('--heure', default='07:00')
    analyseur.add_argument('--minutes', type=int, help='Durée maximale de cette exécution.')
    analyseur.add_argument('--requetes', type=int, help='Nombre maximal de requêtes HTTP, reprises incluses.')
    args = analyseur.parse_args()
    if args.self_test:
        self_test()
    elif args.etat:
        afficher_etat()
    elif args.audit:
        registre = Registre()
        print(f'{len(registre.ids)} identifiants réservés ; {len(registre.doublons_existants)} doublon(s) exact(s) repéré(s).')
        for item in registre.doublons_existants[:30]:
            print(item)
        print('Aucun fichier modifié.')
    elif args.installer_tache:
        installer_tache_quotidienne(args.heure)
    elif args.supprimer_tache:
        supprimer_tache_quotidienne()
    else:
        secondes = args.minutes * 60 if args.minutes is not None else CONFIG['collecte']['duree_max_secondes']
        requetes = args.requetes if args.requetes is not None else CONFIG['collecte']['requetes_max']
        if not 0 < secondes <= 43200 or requetes <= 0:
            analyseur.error('Durée entre 1 minute et 12 heures, et requêtes strictement positives.')
        mode = 'historique' if args.historique else ('recent' if args.sans_historique else 'quotidien')
        main(mode, secondes, requetes)


if __name__ == '__main__':
    multiprocessing.freeze_support()
    point_entree()
