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
VERSION = '3.1'
MAINTENANT = datetime.now().astimezone()
HORODATAGE = MAINTENANT.isoformat(timespec='seconds')
DATE_TAG = MAINTENANT.strftime('%Y%m%d')
EXECUTION = MAINTENANT.strftime('%Y%m%d_%H%M%S_%f')
DOSSIER_PREUVES = RACINE / 'captures' / 'collecte'
ATOM = '{http://www.w3.org/2005/Atom}'
ENTETES = {'User-Agent': 'PIC-CTI-Collector/3.1 (public passive collection)'}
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


def recuperer(url, budget, hotes=None, timeout=None, max_octets=None):
    hotes = set(hotes or [urlparse(url).hostname])
    reglages = CONFIG['collecte']
    timeout = timeout or reglages['timeout_secondes']
    essais = reglages['tentatives_http']
    limite = max_octets or reglages['reponse_max_octets']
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
        texte = nettoyer(document['texte'])
        ordre_tlp = ('RED', 'AMBER+STRICT', 'AMBER', 'GREEN', 'CLEAR')
        marques = set(re.findall(
            r'\bTLP\s*:\s*(RED|AMBER\+STRICT|AMBER|GREEN|CLEAR)\b',
            (document['titre'] + ' ' + texte).upper()))
        for declaration in (source.get('tlp'), document.get('tlp')):
            if declaration:
                valeur = re.sub(r'\s+', '', str(declaration)).upper()
                if valeur not in {'TLP:' + marque for marque in ordre_tlp}:
                    raise ValueError('Marquage TLP non reconnu : ' + valeur)
                marques.add(valeur[4:])
        tlp = 'TLP:' + next((marque for marque in ordre_tlp if marque in marques), 'CLEAR')
        signature = empreinte({'titre': document['titre'].strip(),
                              'texte': re.sub(r'\s+', ' ', document['texte']).strip(),
                              'date_publication': document.get('date'),
                              'enrichissement_internetdb': document.get('internetdb'),
                              **({'tlp': tlp} if tlp != 'TLP:CLEAR' else {}),
                              **({'observation_reseau': document['observation_reseau']}
                                 if document.get('observation_reseau') else {})})
        if signature in self.versions.get(cle, set()) or signature == references.get(cle):
            return None
        if cle in self.anciens and cle not in references:
            # Première relecture d'une ancienne fiche : référence, sans doublon de migration.
            references[cle] = signature
            return None
        prefixe = {'institutionnel': 'HIST', 'flux_cti': 'CTI',
                   'telegram': 'TG', 'telemetrie_reseau': 'NET'}.get(
                       source.get('famille', 'institutionnel'), 'OSINT')
        for _ in range(len(self.ids) + 1):
            self.compteurs[prefixe] = self.compteurs.get(prefixe, 0) + 1
            identifiant = f'INT-{prefixe}-{DATE_TAG}-{self.compteurs[prefixe]:03d}'
            if identifiant not in self.ids:
                break
        self.ids.add(identifiant)
        maintenant = datetime.now().astimezone().isoformat(timespec='seconds')
        cves = sorted(set(re.findall(r'\bCVE-\d{4}-\d{4,}\b', texte.upper())))
        mots = sorted(set(m for c in correspondances for m in c['mots']), key=lambda mot: (normaliser(mot), mot))
        entree = {
            'id': identifiant, 'statut': 'RÉEL', 'niveau': document.get('niveau', 'secteur'),
            'famille_source': source.get('famille', 'institutionnel'),
            'source_nom': source['nom'], 'source_url': url, 'capture': None,
            'date_collecte': maintenant, 'collecte_par': 'Yazid KABRE',
            'resume': nettoyer(document['titre'] + '. ' + texte)[:500],
            'titre': nettoyer(document['titre']), 'client_concerne': None,
            'actif_concerne': None, 'iocs': document.get('iocs', []),
            'cotation_amiraute': source.get('cotation', 'C3'),
            'tlp': tlp,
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
        for champ in ('observation_reseau', 'qualification', 'date_observation', 'licence_source'):
            if document.get(champ) is not None:
                entree[champ] = copy.deepcopy(document[champ])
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
                   'internetdb': document.get('internetdb'),
                   'observation_reseau': document.get('observation_reseau'),
                   'qualification': document.get('qualification'),
                   'date_observation': document.get('date_observation'),
                   'licence_source': document.get('licence_source')}
        preuve = {'id': identifiant, 'source_nom': source['nom'], 'source_url': url,
                  'tlp': entree['tlp'],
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
            bilan.setdefault(identifiant, {'nom': source['nom'], 'famille': 'institutionnel',
                'actif': True, 'etat': 'non_lance', 'examines': 0, 'retenus': 0,
                'doublons': 0, 'hors_profil': 0, 'erreurs': 0, 'consultations_reussies': 0})
            item = bilan[identifiant]
            if identifiant in suspendues or time.time() < suivi.get('reprendre_apres', 0):
                continue
            etat['rotation'] = (sources.index(source) + 1) % len(sources)
            requetes_avant = budget.requetes
            item['etat'] = 'en_cours'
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
                item['etat'] = 'consulte' if budget.requetes > requetes_avant else 'reprise_locale'
                if budget.requetes > requetes_avant:
                    item['consultations_reussies'] += 1
            except FinBudget:
                item['etat'] = 'budget_atteint'
                raise
            except SourceDifferee as erreur:
                item.update({'etat': 'differe', 'derniere_erreur': str(erreur)})
                item['erreurs'] += 1
                etat['sources'][identifiant]['reprendre_apres'] = time.time() + erreur.secondes
                etat['sources'][identifiant]['derniere_erreur'] = str(erreur)
                suspendues.add(identifiant)
                print(f"{source['nom']} : {erreur}", flush=True)
            except (requests.RequestException, ValueError) as erreur:
                item.update({'etat': 'erreur', 'derniere_erreur': str(erreur)})
                item['erreurs'] += 1
                etat['sources'][identifiant]['derniere_erreur'] = str(erreur)
                suspendues.add(identifiant)
                print(f"{source['nom']} : {erreur} Reprise conservée.", flush=True)
            ecrire_json(chemin, etat)


def lire_flux(contenu):
    racine = ET.fromstring(contenu)
    if racine.tag.rsplit('}', 1)[-1].lower() not in ('rss', 'feed', 'rdf'):
        raise ValueError('La réponse ne contient pas un flux RSS ou Atom reconnu.')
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
    if not flux.get('actif', True) or CONFIG['plafonds']['rss_par_flux'] <= 0:
        return 0, 0
    articles = lire_flux(recuperer(flux['url'], budget, flux.get('hotes_autorises')).content)
    nouvelles, pertinents = [], 0
    for doc in articles:
        texte = doc['titre'] + ' ' + doc['texte']
        if re.search(r'\bTLP\s*:\s*(RED|AMBER|GREEN)\b', texte, flags=re.I):
            continue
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


def domaine_de_flux(valeur):
    valeur = str(valeur).strip().lower().rstrip('.')
    if not valeur or valeur.startswith('#') or any(c in valeur for c in '/:@?#\\'):
        return None
    try:
        valeur = valeur.encode('idna').decode('ascii')
    except UnicodeError:
        return None
    if len(valeur) > 253 or not re.fullmatch(
            r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}', valeur):
        return None
    return valeur


def collecter_indicateurs(profils, registre, exporteur, budget, references, suivi=None):
    source = CONFIG['flux_cti']
    resultat = {'nom': source['nom'], 'famille': 'flux_cti', 'etat': 'desactive',
                'examines': 0, 'retenus': 0, 'deja_connus': 0, 'consultations_reussies': 0,
                'domaines_a_extension_africaine': 0, 'extensions_observees': []}
    if not source.get('actif', True) or CONFIG['plafonds']['flux_cti'] <= 0:
        return resultat
    if suivi is None:
        suivi = {}
    reponse = recuperer(source['url'], budget, source['hotes_autorises'],
                       max_octets=source.get('max_octets', 25 * 1024 * 1024))
    if 'html' in reponse.headers.get('Content-Type', '').lower() or reponse.text.lstrip().startswith('<'):
        raise ValueError('Le flux CTI a renvoyé une page HTML au lieu de sa liste de domaines.')
    domaines, valides = {}, 0
    suffixes = set(CONFIG['tld_afrique'])
    for rang, ligne in enumerate(reponse.text.splitlines()):
        if rang % 2000 == 0 and time.monotonic() >= budget.fin:
            raise FinBudget('Durée maximale atteinte pendant la lecture du flux CTI.')
        hote = domaine_de_flux(ligne)
        if hote is None:
            continue
        valides += 1
        suffixe = hote.rsplit('.', 1)[-1]
        if suffixe in suffixes:
            domaines.setdefault(suffixe, set()).add(hote)
    if not valides:
        raise ValueError('Le flux CTI ne contient aucun domaine valide ; réponse non reconnue.')
    resultat.update({'etat': 'consulte', 'examines': valides, 'consultations_reussies': 1,
                     'domaines_a_extension_africaine': sum(len(v) for v in domaines.values()),
                     'extensions_observees': sorted(domaines)})
    # Répartir la lecture entre extensions pour ne pas remplir chaque lot avec le même pays.
    classes = {suffixe: sorted(hotes) for suffixe, hotes in domaines.items()}
    positions = {}
    dernier = suivi.setdefault('dernier_domaine', {})
    for suffixe, hotes in classes.items():
        precedent = dernier.get(suffixe, '')
        positions[suffixe] = next((i for i, hote in enumerate(hotes) if hote > precedent), 0)
    suffixes = sorted(classes)
    depart = int(suivi.get('rotation_extension', 0)) % max(1, len(suffixes))
    suffixes = suffixes[depart:] + suffixes[:depart]
    restants = {s: len(classes[s]) for s in suffixes}
    plafond = int(CONFIG['plafonds']['flux_cti'])
    maximum_examines = int(source.get('domaines_max_par_execution', 3000))
    analyses = 0
    try:
        while any(restants.values()) and resultat['retenus'] < plafond and analyses < maximum_examines:
            for suffixe in suffixes:
                if not restants[suffixe]:
                    continue
                if time.monotonic() >= budget.fin:
                    raise FinBudget('Durée maximale atteinte pendant le filtrage CTI.')
                hotes = classes[suffixe]
                hote = hotes[positions[suffixe]]
                code = suffixe.upper()
                document = {
                    'url': source['url'], 'titre': 'Domaine signalé par ' + source['nom'],
                    'texte': 'Domaine présent dans la liste publique de phishing : ' + defang(hote) + '. '
                             'L’extension .' + suffixe + ' constitue seulement un indice géographique. '
                             'Le secteur, la localisation des victimes et une attaque en Afrique ne sont pas établis.',
                    'date': None, 'date_brute': None,
                    'date_observation': datetime.now(timezone.utc).isoformat(timespec='seconds'),
                    'cle_document': 'ioc:' + empreinte([('domain', hote)]),
                    'niveau': 'pays', 'niveau_lecture': 'indicateur_flux',
                    'iocs': [{'type': 'domain', 'valeur': hote}],
                    'licence_source': copy.deepcopy(source['licence']),
                    'qualification': {'indice_geographique': 'extension_du_domaine',
                                      'extension': suffixe,
                                      'code_reference': code if code in CONFIG['pays'] or code in CONFIG.get('territoires_africains', {}) else None,
                                      'secteur_confirme': False, 'victime_localisee': False,
                                      'verifie_par_visite_du_domaine': False,
                                      'validite': 'signalement présent lors de la collecte ; pas une consigne de blocage permanente'},
                }
                entree = registre.nouvelle_entree(source, document, [], references, 'indicateur_tld_a_qualifier')
                if entree:
                    exporteur.ajouter([entree])
                    resultat['retenus'] += 1
                else:
                    resultat['deja_connus'] += 1
                # Le domaine est mémorisé seulement après son export ou sa déduplication.
                dernier[suffixe] = hote
                positions[suffixe] = (positions[suffixe] + 1) % len(hotes)
                restants[suffixe] -= 1
                analyses += 1
                suivi['rotation_extension'] = (sorted(classes).index(suffixe) + 1) % len(classes)
                if resultat['retenus'] >= plafond or analyses >= maximum_examines:
                    break
    except FinBudget:
        resultat['etat'] = 'budget_atteint'
    resultat['indicateurs_examines'] = analyses
    suivi['dernier_bilan'] = resultat
    return resultat


def plan_telegram():
    reglages = CONFIG['telegram_revue']
    print("Veille Telegram manuelle — aucune requête réseau.")
    for canal in reglages['canaux']:
        print(f"{canal['nom']} ({canal['zone']}) : https://t.me/s/{canal['canal']}")
    themes = list(dict.fromkeys(reglages['themes'] + [mot for c in criteres_des_profils(lire_profils()) for mot in c['mots']]))
    print("Thèmes : " + ", ".join(themes))
    print("Pays : " + ", ".join(f"{code} ({noms[0]})" for code, noms in sorted(CONFIG['pays'].items())))
    print("Conditions : " + reglages['conditions'])


def url_note_telegram(url, canaux):
    if not isinstance(url, str):
        raise ValueError("Lien Telegram absent.")
    p = urlparse(url)
    m = re.fullmatch(r'/(?:s/)?([A-Za-z][A-Za-z0-9_]{4,31})/([1-9][0-9]*)/?', p.path)
    if (p.scheme != 'https' or p.netloc.lower() != 't.me' or not m
            or p.query or p.fragment):
        raise ValueError("Lien exact vers une publication publique attendu (sans paramètres).")
    canal = m[1].lower()
    if canal not in canaux:
        raise ValueError("Canal hors du registre de veille manuelle.")
    return f'https://t.me/{canal}/{m[2]}', canaux[canal]


def importer_notes_telegram(fichier, sortie, racine=RACINE):
    """Prépare les notes originales de l'analyste en réception privée, sans réseau."""
    fichier, sortie, racine = Path(fichier).resolve(), Path(sortie).resolve(), Path(racine).resolve()
    if sortie == racine or racine in sortie.parents:
        raise ValueError("La réception Telegram doit rester hors du dépôt et de la publication automatique.")
    if sortie == fichier or sortie.exists():
        raise ValueError("Choisir un nouveau fichier de sortie, sans écraser un fichier existant.")
    if not sortie.parent.is_dir():
        raise ValueError("Le dossier privé de réception doit déjà exister.")
    if fichier.stat().st_size > 10_000_000:
        raise ValueError("Lot de notes trop volumineux (10 Mo maximum).")
    notes = json.loads(fichier.read_text(encoding='utf-8-sig'))
    if not isinstance(notes, list):
        raise ValueError("Le lot doit être une liste de notes rédigées manuellement.")
    canaux = {c['canal'].lower(): c for c in CONFIG['telegram_revue']['canaux']}
    criteres = criteres_des_profils(lire_profils(racine))
    deja_vus = set()
    for ancien in (racine / 'exports').glob('*.json'):
        for entree in charger_entrees_json(ancien):
            if isinstance(entree, dict) and entree.get('famille_source') == 'telegram':
                try:
                    deja_vus.add(url_note_telegram(entree.get('source_url'), canaux)[0])
                except ValueError:
                    pass
    # Ne pas lire des publications Telegram ni de captures : uniquement les notes fournies.
    fiches, refuses, doublons = [], [], 0
    for numero, note in enumerate(notes, 1):
        try:
            if not isinstance(note, dict):
                raise ValueError("Note invalide.")
            if not all(note.get(cle) is True for cle in ('redigee_manuellement', 'sans_donnees_personnelles')):
                raise ValueError("Confirmer la rédaction personnelle et l'absence de données personnelles.")
            url, canal = url_note_telegram(note.get('source_url'), canaux)
            if url in deja_vus:
                doublons += 1
                continue
            resume = note.get('resume')
            if (not isinstance(resume, str) or not 15 <= len(resume.strip()) <= 500
                    or re.search(r'https?://|\.onion\b|\bwww\.|[\w.+-]+@[\w.-]+\.[\w.-]+', resume, re.I)
                    or nettoyer(resume) != re.sub(r'\s+', ' ', resume).strip()):
                raise ValueError("Résumé original de 15 à 500 caractères, sans liens, identifiants ou données personnelles.")
            correspondances = correspondances_profils(resume, criteres)
            if not correspondances:
                raise ValueError("La note ne contient pas de lien sectoriel ou technologique avec les profils.")
            pays = note.get('pays')
            if (not isinstance(pays, list) or not pays or any(not isinstance(code, str) or code not in CONFIG['pays'] for code in pays)):
                raise ValueError("Au moins un code de pays africain du référentiel est nécessaire.")
            jour_publication = note.get('date_publication')
            jour_collecte = note.get('date_collecte')
            for jour in (jour_publication, jour_collecte):
                if not isinstance(jour, str) or not re.fullmatch(r'\d{4}-\d{2}-\d{2}', jour):
                    raise ValueError("Dates exactes au format AAAA-MM-JJ requises.")
                datetime.strptime(jour, '%Y-%m-%d')
            if not jour_publication <= jour_collecte <= datetime.now().astimezone().date().isoformat():
                raise ValueError("Dates incohérentes.")
            cotation = note.get('cotation_amiraute')
            if not isinstance(cotation, str) or not re.fullmatch(r'[A-F][1-6]', cotation):
                raise ValueError("Cotation Amirauté proposée attendue (A1 à F6).")
            tlp = note.get('tlp')
            if tlp not in ('TLP:CLEAR', 'TLP:GREEN', 'TLP:AMBER', 'TLP:AMBER+STRICT', 'TLP:RED'):
                raise ValueError("Marquage TLP explicite nécessaire.")
            # Pas de preuve fabriquée : référence locale et empreinte d'un fichier autorisé existant.
            preuve = note.get('capture')
            if not isinstance(preuve, str) or not preuve or Path(preuve).is_absolute():
                raise ValueError("Capture locale expurgée, avec chemin relatif au lot, requise.")
            dossier = fichier.parent
            chemin = (dossier / preuve).resolve()
            if dossier not in chemin.parents or not chemin.is_file():
                raise ValueError("Fichier de preuve introuvable ou hors du dossier privé.")
            if note.get('preuve_revue_et_autorisee') is not True:
                raise ValueError("Confirmer que la capture est autorisée, expurgée et vérifiée.")
            if chemin.stat().st_size > 10_000_000:
                raise ValueError("Fichier de preuve trop volumineux.")
            empreinte_preuve = hashlib.sha256(chemin.read_bytes()).hexdigest()
            fiches.append({
                'famille_source': 'telegram', 'statut': 'RÉEL', 'niveau': 'secteur',
                'source_nom': canal['nom'], 'source_url': url, 'date_publication': jour_publication,
                'date_collecte': jour_collecte, 'collecte_par': 'Yazid KABRE',
                'pays_mentionnes': sorted(set(pays)), 'resume': resume.strip(),
                'profils_correspondants': correspondances,
                'capture': preuve, 'empreinte_capture_sha256': empreinte_preuve,
                'cotation_amiraute': cotation, 'cotation_statut': 'proposée, à valider par un analyste',
                'tlp': tlp, 'preuve_incident_local': False, 'client_concerne': None,
                'utilisation_ia_autorisee': False, 'publication_automatique_autorisee': False,
                'etat': 'a_valider_avant_integration',
            })
            deja_vus.add(url)
        except (OSError, ValueError, TypeError) as erreur:
            # Ne pas réimprimer les notes ni les chemins potentiellement sensibles.
            refuses.append({'ligne': numero, 'motif': str(erreur) if isinstance(erreur, ValueError) else 'Fichier ou note invalide.'})
    resultat = {
        'mode': 'reception_privee_notes_manuelles', 'date_preparation': datetime.now().astimezone().isoformat(),
        'a_valider_avant_integration': fiches, 'doublons': doublons, 'refuses': refuses,
        'note': "Notes de l'analyste, sans collecte automatique ni copie des messages. Ne pas publier ni transmettre à l'IA sans autorisation séparée. Les captures restent dans le dossier du lot.",
    }
    with sortie.open('x', encoding='utf-8') as fichier_sortie:
        json.dump(resultat, fichier_sortie, ensure_ascii=False, indent=2)
    print(f"Réception privée : {len(fiches)} note(s), {doublons} doublon(s), {len(refuses)} refus. Aucun push ni accès réseau.")
    return resultat


def lire_page_telegram(contenu, canal):
    if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{4,31}', canal):
        raise ValueError('Nom de canal Telegram invalide.')
    page = BeautifulSoup(contenu, 'html.parser')
    blocs = page.select('div.tgme_widget_message[data-post]')
    if not blocs and page.select_one('.tgme_channel_info') is None:
        raise ValueError('Aperçu Telegram public absent ou inaccessible.')
    messages, numeros, vus, invalides = [], [], set(), 0
    for bloc in blocs:
        post = re.fullmatch(re.escape(canal) + r'/([1-9][0-9]*)',
                            str(bloc.get('data-post', '')), flags=re.I)
        if not post:
            continue
        numero = int(post.group(1))
        if numero in vus:
            continue
        vus.add(numero)
        numeros.append(numero)
        zone = bloc.select_one('.tgme_widget_message_text')
        balise_date = bloc.select_one('a.tgme_widget_message_date time[datetime]')
        if zone is None:
            continue
        date_brute = balise_date.get('datetime', '') if balise_date else ''
        try:
            date = datetime.fromisoformat(date_brute.replace('Z', '+00:00'))
            if date.tzinfo is None:
                raise ValueError('Fuseau absent.')
            date = date.astimezone(timezone.utc)
        except (TypeError, ValueError, OverflowError):
            invalides += 1
            continue
        texte = nettoyer(zone.get_text(' ', strip=True))
        if texte:
            messages.append({'numero': numero, 'url': f'https://t.me/{canal}/{numero}',
                             'date': date, 'date_brute': date_brute, 'texte': texte})
    return messages, numeros, invalides


def requetes_telegram_afrique():
    requetes = list(CONFIG['telegram'].get('requetes', []))
    for code, noms in sorted(CONFIG['pays'].items()):
        if noms:
            requetes.append(noms[0])
    return list(dict.fromkeys(str(q).strip() for q in requetes if str(q).strip()))


def collecter_telegram(profils, registre, exporteur, criteres, catalogue, budget,
                       references, suivi=None):
    reglages = CONFIG['telegram']
    plafond = int(CONFIG['plafonds']['telegram_par_canal'])
    resultat = {'nom': 'Telegram public', 'famille': 'telegram', 'etat': 'desactive',
                'examines': 0, 'retenus': 0, 'deja_connus': 0, 'sources': []}
    if not reglages.get('actif') or plafond <= 0:
        return resultat
    if suivi is None:
        suivi = {}
    resultat['etat'] = 'aucune_source'
    maintenant = datetime.now(timezone.utc)
    limite = maintenant - timedelta(days=int(reglages.get('jours', 365)))
    requetes = requetes_telegram_afrique()
    nombre_requetes = max(0, int(reglages.get('requetes_par_execution', 4)))
    pages_max = max(1, int(reglages.get('pages_max', 2)))
    etats_canaux = suivi.setdefault('canaux', {})
    canaux = [c for c in reglages.get('canaux', []) if c.get('actif', True)]
    debut_canaux = int(suivi.get('rotation_canaux', 0)) % max(1, len(canaux))
    for rang in range(len(canaux)):
        canal = canaux[(debut_canaux + rang) % len(canaux)]
        identifiant = canal['canal']
        if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{4,31}', identifiant):
            raise ValueError('Nom de canal Telegram invalide : ' + identifiant)
        suivi['rotation_canaux'] = (debut_canaux + rang + 1) % len(canaux)
        progression = etats_canaux.setdefault(identifiant, {'rotation_requetes': 0})
        source = {'nom': 'Telegram public (' + canal['nom'] + ')',
                  'famille': 'telegram', 'cotation': canal.get('cotation', 'C3')}
        bilan = {'nom': source['nom'], 'famille': 'telegram', 'etat': 'en_cours',
                 'pages_lues': 0, 'examines': 0, 'retenus': 0, 'deja_connus': 0,
                 'dates_ignorees': 0, 'restrictions_tlp': 0, 'erreurs': []}
        resultat['sources'].append(bilan)
        depart = int(progression.get('rotation_requetes', 0)) % max(1, len(requetes))
        selection_requetes = [('', None)]
        selection_requetes.extend((requetes[(depart + i) % len(requetes)],
                                   (depart + i + 1) % len(requetes))
                                  for i in range(min(nombre_requetes, len(requetes))))
        messages_vus = set()
        arret_budget = False
        try:
            for requete, rotation_suivante in selection_requetes:
                avant = None
                for _ in range(pages_max):
                    budget.verifier()
                    params = {}
                    if requete:
                        params['q'] = requete
                    if avant is not None:
                        params['before'] = avant
                    url = 'https://t.me/s/' + identifiant
                    if params:
                        url += '?' + urlencode(params)
                    reponse = recuperer(url, budget, ['t.me'])
                    messages, numeros, invalides = lire_page_telegram(reponse.content, identifiant)
                    bilan['pages_lues'] += 1
                    bilan['dates_ignorees'] += invalides
                    for message in messages:
                        if message['numero'] in messages_vus:
                            continue
                        messages_vus.add(message['numero'])
                        bilan['examines'] += 1
                        if message['date'] < limite or message['date'] > maintenant + timedelta(minutes=5):
                            bilan['dates_ignorees'] += 1
                            continue
                        texte = message['texte']
                        if re.search(r'\bTLP\s*:\s*(RED|AMBER|GREEN)\b', texte, flags=re.I):
                            bilan['restrictions_tlp'] += 1
                            continue
                        pays, indices = correspondance_afrique(texte)
                        correspondances = correspondances_profils(texte, criteres)
                        if not indices or not correspondances:
                            continue
                        doc = {'url': message['url'], 'titre': 'Publication publique de ' + canal['nom'],
                               'texte': texte, 'date': message['date'].date().isoformat(),
                               'date_brute': message['date_brute'], 'pays_mentions': pays,
                               'niveau_lecture': 'publication_telegram', 'page_archive': url}
                        enrichir_kev(doc, catalogue)
                        entree = registre.nouvelle_entree(source, doc, correspondances, references,
                                                          'signalement_a_verifier')
                        if entree:
                            exporteur.ajouter([entree])
                            bilan['retenus'] += 1
                        else:
                            bilan['deja_connus'] += 1
                        if bilan['retenus'] >= plafond:
                            break
                    if bilan['retenus'] >= plafond:
                        break
                    if not numeros or (avant is not None and min(numeros) >= avant):
                        break
                    if messages and all(m['date'] < limite for m in messages):
                        break
                    avant = min(numeros)
                if rotation_suivante is not None:
                    progression['rotation_requetes'] = rotation_suivante
                if bilan['retenus'] >= plafond:
                    break
            bilan['etat'] = 'consulte'
        except FinBudget:
            bilan['etat'] = 'budget_atteint'
            arret_budget = True
        except (requests.RequestException, ValueError, SourceDifferee) as erreur:
            bilan['etat'] = 'erreur'
            bilan['erreurs'].append(type(erreur).__name__ + ' : ' + str(erreur))
        finally:
            resultat['examines'] += bilan['examines']
            resultat['retenus'] += bilan['retenus']
            resultat['deja_connus'] += bilan['deja_connus']
            progression['dernier_bilan'] = bilan
            print(f"{source['nom']} : {bilan['examines']} examinés, {bilan['retenus']} fiches, "
                  f"{len(bilan['erreurs'])} erreur(s).", flush=True)
        if arret_budget:
            resultat['etat'] = 'budget_atteint'
            return resultat
    if resultat['sources']:
        resultat['etat'] = ('consulte' if all(s['etat'] == 'consulte' for s in resultat['sources'])
                            else 'partiel' if any(s['pages_lues'] for s in resultat['sources']) else 'erreur')
    return resultat


def profils_telecom(profils):
    return [
        {'profil': profil['_fichier'], 'secteur': profil['secteur'],
         'mots': ['connectivite Internet'],
         'motif': 'Mesure agregee du reseau, pertinente pour le secteur telecommunications.'}
        for profil in profils
        if normaliser(profil.get('secteur', '')) in
        {'telecommunications', 'telecommunication', 'telecom', 'telecoms'}
    ]

def document_ioda(evenement, source_url, pays_autorises, attribution):
    """Conserve une observation de mesure sans en déduire une cyberattaque."""
    if not isinstance(evenement, dict):
        raise ValueError('Evenement IODA invalide.')
    lieu = str(evenement.get('location', ''))
    if not re.fullmatch(r'country/[A-Z]{2}', lieu):
        return None
    code = lieu.rsplit('/', 1)[1]
    if code not in pays_autorises:
        return None
    if evenement.get('overlaps_window') is False:
        return None
    debut = evenement.get('start')
    duree = evenement.get('duration')
    if (isinstance(debut, bool) or not isinstance(debut, (int, float))
            or not float(debut).is_integer() or debut < 0):
        raise ValueError('Date de mesure IODA invalide.')
    if (duree is not None and (isinstance(duree, bool)
            or not isinstance(duree, (int, float)) or duree < 0
            or duree != duree or abs(duree) == float('inf'))):
        raise ValueError('Duree IODA invalide.')
    signal = str(evenement.get('datasource') or '')
    methode = str(evenement.get('method') or '')
    if not signal or not methode:
        raise ValueError('Signal ou methode IODA absent.')
    date = datetime.fromtimestamp(debut, timezone.utc).isoformat()
    nom = nettoyer(evenement.get('location_name') or code)
    identite = {'lieu': lieu, 'debut': int(debut), 'signal': signal, 'methode': methode}
    mesure = {
        'lieu': lieu, 'debut_observe': date, 'signal': signal, 'methode': methode,
        'duree_retournee_secondes': duree,
        'fin_confirmee': False,
        'interpretation': 'Anomalie de connectivite observee. Cause non determinee ; '
                          'une fin bornee par la requete ne prouve pas un retablissement.',
        'attribution': attribution,
    }
    texte = (
        f'IODA signale une anomalie de connectivite pour {nom} ({code}), '
        f'debut observe le {date}, signal {signal}, methode {methode}. '
        'Il s\'agit d\'une observation a l\'echelle du pays. '
        'La cause est indeterminee ; aucune cyberattaque ni entreprise touchee n\'est etablie.'
    )
    if duree is not None:
        texte += f' Duree retournee dans la fenetre consultee : {duree:g} secondes ; fin non confirmee.'
    return {
        'url': source_url,
        'cle_document': 'ioda:' + empreinte(identite),
        'titre': f'IODA : anomalie de connectivite au {nom} ({code})',
        'texte': texte,
        'date': None,
        'date_brute': None,
        'date_observation': date,
        'pays_mentions': [code],
        'niveau': 'pays',
        'niveau_lecture': 'mesure_agregee_api',
        'observation_reseau': mesure,
        'qualification': {'cause': 'indeterminee', 'cyberattaque_confirmee': False,
                          'portee': 'mesure_agregee_pays',
                          'date_observation': date,
                          'date_publication': 'non_communiquee_par_api'},
        'page_archive': source_url,
        'iocs': [],
    }

def collecter_telemetrie(profils, registre, exporteur, budget, references, etat, chemin):
    source = CONFIG['telemetrie_reseau']
    resultat = {'nom': source['nom'], 'famille': source['famille'], 'examines': 0,
                'retenus': 0, 'deja_connus': 0, 'requetes': 0,
                'consultations_reussies': 0, 'erreurs': []}
    if not source.get('actif'):
        resultat['etat'] = 'desactivee'
        return resultat
    correspondances = profils_telecom(profils)
    if not correspondances:
        resultat['etat'] = 'aucun_profil_telecom'
        return resultat
    pays = sorted(CONFIG['pays'])
    maintenant = int(datetime.now(timezone.utc).timestamp())
    fin = maintenant - maintenant % 3600
    suivi = etat.setdefault('telemetrie_reseau', {}).setdefault(source['id'], {})
    if not suivi.get('lots') or all(lot['termine'] for lot in suivi['lots']):
        if suivi.get('fin', 0) >= fin:
            resultat['etat'] = 'fenetre_deja_parcourue'
            return resultat
        largeur = source['pays_par_lot']
        suivi.update({
            'debut': fin - source['jours'] * 86400, 'fin': fin, 'rotation': 0,
            'lots': [{'pays': pays[i:i + largeur], 'page': 0, 'termine': False}
                     for i in range(0, len(pays), largeur)],
        })
        ecrire_json(chemin, etat)
    limites = source['elements_par_page']
    suivi['dernier_bilan'] = resultat
    consultes = set()
    for _ in range(source['pages_max_par_execution']):
        try:
            budget.verifier()
        except FinBudget:
            resultat['etat'] = 'budget_atteint'
            ecrire_json(chemin, etat)
            raise
        lots = suivi['lots']
        index = next(((suivi['rotation'] + i) % len(lots) for i in range(len(lots))
                      if not lots[(suivi['rotation'] + i) % len(lots)]['termine']
                      and (suivi['rotation'] + i) % len(lots) not in consultes), None)
        if index is None:
            break
        lot = lots[index]
        suivi['rotation'] = (index + 1) % len(lots)
        parametres = {'entityType': 'country', 'entityCode': ','.join(lot['pays']),
                      'from': suivi['debut'], 'until': suivi['fin'],
                      'limit': limites, 'page': lot['page'],
                      'includeAlerts': 'false', 'overall': 'false'}
        url = source['url'] + '?' + urlencode(parametres)
        try:
            resultat['requetes'] += 1
            reponse = recuperer(url, budget, source['hotes_autorises']).json()
            if (not isinstance(reponse, dict) or reponse.get('error')
                    or reponse.get('type') != 'outages.events'
                    or not isinstance(reponse.get('data'), list)):
                raise ValueError('Reponse IODA non reconnue.')
            donnees = reponse['data']
            resultat['examines'] += len(donnees)
            empreinte_page = empreinte(donnees)
            if donnees and lot.get('derniere_page') == empreinte_page:
                raise ValueError('IODA repete la page precedente ; reprise reportee.')
            documents = [document_ioda(e, url, set(lot['pays']), reponse.get('copyright'))
                         for e in donnees]
            resultat['consultations_reussies'] += 1
            for document in documents:
                if document is None:
                    continue
                entree = registre.nouvelle_entree(source, document, correspondances, references,
                                                 'anomalie_connectivite_pays')
                if entree:
                    exporteur.ajouter([entree])
                    resultat['retenus'] += 1
                else:
                    resultat['deja_connus'] += 1
            lot['page'] += 1
            lot['derniere_page'] = empreinte_page
            lot['termine'] = len(donnees) < limites
            lot.pop('derniere_erreur', None)
            if lot['termine']:
                consultes.add(index)
            ecrire_json(chemin, etat)
        except FinBudget:
            resultat['etat'] = 'budget_atteint'
            ecrire_json(chemin, etat)
            raise
        except (requests.RequestException, ValueError, SourceDifferee) as erreur:
            message = type(erreur).__name__ + ' : ' + str(erreur)
            lot['derniere_erreur'] = message
            resultat['erreurs'].append({'pays': lot['pays'], 'message': message})
            consultes.add(index)
            ecrire_json(chemin, etat)
            if isinstance(erreur, SourceDifferee):
                break
    resultat['pays_parcourus'] = sorted(code for lot in suivi['lots'] if lot['termine']
                                       for code in lot['pays'])
    resultat['pays_en_attente'] = sorted(code for lot in suivi['lots'] if not lot['termine']
                                        for code in lot['pays'])
    resultat['fenetre'] = {'debut': suivi['debut'], 'fin': suivi['fin']}
    resultat['etat'] = 'succes' if not resultat['pays_en_attente'] else 'partiel_reprise'
    if not resultat['consultations_reussies'] and resultat['erreurs']:
        resultat['etat'] = 'erreur'
    ecrire_json(chemin, etat)
    return resultat


def sources_actives():
    return [s for s in CONFIG['historique']['sources'] if s.get('actif', True)]


def verifier_config():
    for cle in ('duree_max_secondes', 'requetes_max', 'timeout_secondes', 'tentatives_http', 'reponse_max_octets'):
        if not isinstance(CONFIG['collecte'].get(cle), (int, float)) or CONFIG['collecte'][cle] <= 0:
            raise ValueError('Limite positive obligatoire : collecte.' + cle)
    if CONFIG['collecte']['duree_max_secondes'] > 43200:
        raise ValueError('La durée d’une exécution ne doit pas dépasser douze heures.')
    for famille in ('flux_cti', 'telegram', 'telemetrie_reseau', 'rss'):
        part = CONFIG['collecte'].get('parts_veille', {}).get(famille)
        if not isinstance(part, int) or isinstance(part, bool) or part <= 0:
            raise ValueError('Part de budget positive obligatoire : ' + famille)
    for cle in ('flux_cti', 'telegram_par_canal', 'rss_par_flux'):
        valeur = CONFIG['plafonds'].get(cle)
        if not isinstance(valeur, int) or isinstance(valeur, bool) or valeur < 0:
            raise ValueError('Plafond invalide : ' + cle)
    for nom in ('flux_cti', 'telemetrie_reseau'):
        source = CONFIG[nom]
        if source.get('actif', False) and not url_autorisee(source['url'], source['hotes_autorises']):
            raise ValueError('Source hors domaine autorisé : ' + nom)
    for cle in ('jours', 'pays_par_lot', 'elements_par_page', 'pages_max_par_execution'):
        valeur = CONFIG['telemetrie_reseau'].get(cle)
        if not isinstance(valeur, int) or isinstance(valeur, bool) or valeur <= 0:
            raise ValueError('Paramètre télémétrie invalide : ' + cle)
    if CONFIG['flux_cti'].get('actif') and not CONFIG['flux_cti'].get('licence', {}).get('notice'):
        raise ValueError('Notice de licence du flux CTI absente.')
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
    familles = bilan_familles(bilan, exporteur.entrees)
    rapport = {'version_collecteur': VERSION, 'date_execution': HORODATAGE, 'raison_arret': raison,
        'elements_uniques_collectes': len(exporteur.entrees),
        'export_fiches': exporteur.chemin.name if exporteur.entrees else None,
        'requetes_http': budget.requetes, 'octets_recus': budget.octets,
        'sources': list(bilan.values()), 'archives': details, 'erreurs': erreurs,
        'familles': familles,
        'familles_configurees': sum(f['sources_configurees'] > 0 for f in familles),
        'familles_consultees': sum(f['sources_consultees'] > 0 for f in familles),
        'familles_avec_nouvelles_fiches': sum(f['nouvelles_fiches'] > 0 for f in familles),
        'dark_web': 'non_collecte',
        'substitution_BF06': CONFIG['diversification']['substitution_BF06'],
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
    print(f"Familles : {rapport['familles_configurees']} configurées, "
          f"{rapport['familles_consultees']} consultées, "
          f"{rapport['familles_avec_nouvelles_fiches']} avec de nouvelles fiches.", flush=True)


def collecter_recent(profils, registre, exporteur, criteres, catalogue, budget, etat, chemin, bilan, erreurs):
    references = etat['references_anciennes']

    def indicateurs():
        resultat = collecter_indicateurs(profils, registre, exporteur, budget, references,
                                         suivi=etat.setdefault('flux_cti', {}))
        bilan['indicateurs'].update(resultat)
        print(f"{resultat['nom']} : {resultat['examines']} domaines lus, {resultat['retenus']} nouvelles fiches.", flush=True)

    def telegram():
        resultat = collecter_telegram(profils, registre, exporteur, criteres, catalogue, budget,
                                      references, suivi=etat.setdefault('telegram', {}))
        for source in resultat['sources']:
            bilan[source['nom']].update(source)

    def telemetrie():
        suivi = etat.setdefault('telemetrie_reseau', {}).setdefault(CONFIG['telemetrie_reseau']['id'], {})
        suivi.pop('dernier_bilan', None)
        try:
            resultat = collecter_telemetrie(profils, registre, exporteur, budget, references, etat, chemin)
            bilan['telemetrie'].update(resultat)
        finally:
            dernier = etat.get('telemetrie_reseau', {}).get(CONFIG['telemetrie_reseau']['id'], {}).get('dernier_bilan')
            if dernier:
                bilan['telemetrie'].update(dernier)

    def rss():
        if CONFIG['plafonds']['rss_par_flux'] <= 0:
            return
        flux = [s for s in CONFIG['flux_rss'] if s.get('actif', True)]
        debut = int(etat.get('rotation_rss', 0)) % max(1, len(flux))
        for i in range(len(flux)):
            budget.verifier()
            source = flux[(debut + i) % len(flux)]
            etat['rotation_rss'] = (debut + i + 1) % len(flux)
            item = bilan[source['nom']]
            item['etat'] = 'en_cours'
            try:
                lus, gardes = collecter_rss(source, registre, exporteur, criteres, catalogue, budget, references)
                item.update({'examines': lus, 'retenus': gardes, 'etat': 'consulte', 'consultations_reussies': 1})
                print(f"{source['nom']} : {gardes} nouvelle(s) fiche(s).", flush=True)
            except FinBudget:
                item['etat'] = 'budget_atteint'
                raise
            except (requests.RequestException, ValueError, ET.ParseError, SourceDifferee) as erreur:
                item.update({'etat': 'erreur', 'erreurs': 1, 'derniere_erreur': str(erreur)})
                erreurs.append(source['nom'] + ' : ' + str(erreur))
            finally:
                ecrire_json(chemin, etat)

    groupes = [('flux_cti', indicateurs, 'indicateurs'), ('telegram', telegram, None),
               ('telemetrie_reseau', telemetrie, 'telemetrie'), ('rss', rss, None)]
    parts = CONFIG['collecte']['parts_veille']
    fin, maximum = budget.fin, budget.maximum
    try:
        for i, (nom, fonction, cle_bilan) in enumerate(groupes):
            budget.fin, budget.maximum = fin, maximum
            budget.verifier()
            reste_parts = sum(parts[g[0]] for g in groupes[i:])
            part = parts[nom] / reste_parts
            budget.fin = min(fin, time.monotonic() + max(0.1, (fin - time.monotonic()) * part))
            budget.maximum = min(maximum, budget.requetes + max(1, int((maximum - budget.requetes) * part)))
            if cle_bilan:
                bilan[cle_bilan]['etat'] = 'en_cours'
            try:
                fonction()
            except FinBudget:
                if cle_bilan:
                    bilan[cle_bilan]['etat'] = 'budget_atteint'
                print(f'{nom} : budget de cette famille atteint ; les autres familles peuvent continuer.', flush=True)
            except (requests.RequestException, ValueError, SourceDifferee) as erreur:
                erreurs.append(nom + ' : ' + str(erreur))
                if cle_bilan:
                    bilan[cle_bilan].update({'etat': 'erreur', 'erreurs': 1, 'derniere_erreur': str(erreur)})
                print(f'{nom} : {erreur}', flush=True)
            finally:
                ecrire_json(chemin, etat)
    finally:
        budget.fin, budget.maximum = fin, maximum


def initialiser_bilan(mode):
    bilan = {}

    def ajouter(cle, nom, famille, actif=True, prevu=True):
        bilan[cle] = {'nom': nom, 'famille': famille, 'actif': bool(actif),
                      'etat': 'non_lance' if actif and prevu else 'non_prevu' if actif else 'desactive',
                      'examines': 0, 'retenus': 0, 'doublons': 0, 'hors_profil': 0,
                      'erreurs': 0, 'consultations_reussies': 0}

    for source in CONFIG['historique']['sources']:
        ajouter(source['id'], source['nom'], 'institutionnel', source.get('actif', True), mode != 'recent')
    for source in CONFIG['flux_rss']:
        ajouter(source['nom'], source['nom'], source['famille'],
                source.get('actif', True) and CONFIG['plafonds']['rss_par_flux'] > 0, mode != 'historique')
    ajouter('indicateurs', CONFIG['flux_cti']['nom'], 'flux_cti',
            CONFIG['flux_cti'].get('actif', True) and CONFIG['plafonds']['flux_cti'] > 0, mode != 'historique')
    for canal in CONFIG['telegram'].get('canaux', []):
        nom = 'Telegram public (' + canal['nom'] + ')'
        ajouter(nom, nom, 'telegram', CONFIG['telegram'].get('actif', False)
                and canal.get('actif', True) and CONFIG['plafonds']['telegram_par_canal'] > 0, mode != 'historique')
    ajouter('telemetrie', CONFIG['telemetrie_reseau']['nom'], 'telemetrie_reseau',
            CONFIG['telemetrie_reseau'].get('actif', False), mode != 'historique')
    return bilan


def bilan_familles(bilan, entrees):
    libelles = {'institutionnel': 'Avis institutionnels', 'osint': 'Articles publics OSINT',
                'flux_cti': 'Flux publics d’indicateurs', 'telegram': 'Telegram public',
                'telemetrie_reseau': 'Mesures de connectivité Internet'}
    resultat = []
    for famille, libelle in libelles.items():
        sources = [s for s in bilan.values() if s.get('famille') == famille and s.get('actif', True)]
        consultees = [s for s in sources if s.get('consultations_reussies', 0) > 0
                      or s.get('pages_lues', 0) > 0
                      or any(e['source_nom'] == s['nom'] for e in entrees)]
        echecs = 0
        for source in sources:
            valeur = source.get('erreurs', 0)
            echecs += len(valeur) if isinstance(valeur, list) else int(valeur or 0)
        resultat.append({'famille': famille, 'libelle': libelle,
                         'sources_configurees': len(sources), 'sources_consultees': len(consultees),
                         'nouvelles_fiches': sum(e.get('famille_source') == famille for e in entrees),
                         'erreurs': echecs})
    return resultat


def afficher_familles():
    bilan = initialiser_bilan('quotidien')
    fichiers = sorted((RACINE / 'reports').glob('bilan_collecte_*.json'))
    dernier = json.loads(fichiers[-1].read_text(encoding='utf-8-sig')) if fichiers else {}
    details = {f['famille']: f for f in dernier.get('familles', [])}
    print('Familles préparées ; la consultation réelle dépend du dernier lancement.')
    for ligne in bilan_familles(bilan, []):
        famille = ligne['famille']
        resultat = details.get(famille)
        suite = (f"{resultat['sources_consultees']} source(s) consultée(s), {resultat['nouvelles_fiches']} fiche(s)"
                 if resultat else 'pas encore de bilan détaillé')
        print(f"{famille} : {ligne['sources_configurees']} source(s) configurée(s) ; {suite}")
    print('Dark web : désactivé. La télémétrie réseau ne valide pas BF-06 sans accord de l’encadrant.')
    print('InternetDB : enrichissement, pas une famille indépendante.')
    if not CONFIG['telegram'].get('actif'):
        print('Telegram : revue manuelle, sans accès automatique. --plan-telegram liste les canaux.')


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
    bilan, erreurs, raison, catalogue = initialiser_bilan(mode), [], 'lots_prévus_terminés', {}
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
    assert domaine_de_flux('Exemple.co.za.') == 'exemple.co.za'
    assert domaine_de_flux('https://exemple.co.za/page') is None
    assert domaine_de_flux('utilisateur@exemple.co.za') is None
    assert domaine_de_flux('<html>Refus</html>') is None
    erreur_telegram = {'telegram': {'nom': 'Essai', 'famille': 'telegram',
                                   'actif': True, 'etat': 'erreur', 'erreurs': 1}}
    ligne = next(f for f in bilan_familles(erreur_telegram, []) if f['famille'] == 'telegram')
    assert ligne['sources_consultees'] == 0 and ligne['nouvelles_fiches'] == 0
    erreur_telegram['telegram'].update({'etat': 'consulte', 'consultations_reussies': 1, 'erreurs': 0})
    ligne = next(f for f in bilan_familles(erreur_telegram, []) if f['famille'] == 'telegram')
    assert ligne['sources_consultees'] == 1 and ligne['nouvelles_fiches'] == 0
    mesure = document_ioda({'location': 'country/NG', 'start': 1798588800,
                           'duration': 120, 'datasource': 'bgp', 'method': 'median'},
                          'https://example.com/api', {'NG'}, 'Source de test')
    assert mesure['date'] is None and mesure['date_brute'] is None
    assert mesure['qualification']['cyberattaque_confirmee'] is False
    assert mesure['observation_reseau']['fin_confirmee'] is False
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
    with tempfile.TemporaryDirectory(prefix='pic_telegram_test_') as repertoire:
        dossier = Path(repertoire)
        depot = dossier / 'depot'
        depot.mkdir()
        (depot / 'profiles').mkdir()
        (depot / 'profiles' / 'test.yaml').write_text('secteur: telecom\n', encoding='utf-8')
        preuve = dossier / 'preuve_test.txt'
        preuve.write_text('preuve synthétique, pas de publication réelle', encoding='utf-8')
        notes = dossier / 'notes.json'
        jour = datetime.now().astimezone().date().isoformat()
        note = {'source_url': 'https://t.me/s/digitalbusinessafrica/999999999',
                'date_publication': jour, 'date_collecte': jour,
                'pays': ['BF'], 'resume': 'Note de test sur la sécurité du secteur télécom.',
                'capture': preuve.name, 'cotation_amiraute': 'C3', 'tlp': 'TLP:CLEAR',
                'redigee_manuellement': True, 'sans_donnees_personnelles': True,
                'preuve_revue_et_autorisee': True}
        notes.write_text(json.dumps([note, dict(note, source_url='https://t.me/digitalbusinessafrica/999999999'),
                                     dict(note, source_url='https://t.me/inconnu/123'),
                                     dict(note, source_url='https://t.me/digitalbusinessafrica/999999998',
                                          resume='Contact de test : test@example.com'),
                                     dict(note, source_url='https://t.me/digitalbusinessafrica/999999997',
                                          capture='../preuve_test.txt')]), encoding='utf-8')
        resultat = importer_notes_telegram(notes, dossier / 'reception.json', depot)
        assert len(resultat['a_valider_avant_integration']) == 1
        assert resultat['doublons'] == 1
        assert len(resultat['refuses']) == 3
        assert resultat['a_valider_avant_integration'][0]['utilisation_ia_autorisee'] is False
        assert resultat['a_valider_avant_integration'][0]['publication_automatique_autorisee'] is False
        try:
            importer_notes_telegram(notes, depot / 'reception.json', depot)
        except ValueError:
            pass
        else:
            raise AssertionError('La réception privée ne doit pas être créée dans le dépôt.')
    try:
        Budget(10, 0).verifier()
    except FinBudget:
        pass
    else:
        raise AssertionError('La limite de requêtes ne fonctionne pas.')
    print('TEST LOCAL RÉUSSI — sans réseau ; reprise, déduplication, indicateurs et bilan des familles.')
    print(f'{len(profils)} profils | {len(sources_actives())} archives actives | Afrique entière')
    print('Sans option : veille récente + historique ; --historique : archives seulement.')
    print('Telegram : revue manuelle ; --plan-telegram liste les sources. Dark web désactivé.')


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
            print('Arrêt du processus : durée dépassée ou interruption. Les lots validés sont conservés ; bilan final non garanti.')
            raise SystemExit(2)
        if processus.exitcode:
            raise SystemExit(processus.exitcode)


def point_entree():
    analyseur = argparse.ArgumentParser(description='Collecte CTI africaine, veille et archives avec reprise.')
    actions = analyseur.add_mutually_exclusive_group()
    actions.add_argument('--self-test', action='store_true', help='Essais locaux, sans réseau.')
    actions.add_argument('--historique', action='store_true', help='Archives seules, reprise du checkpoint.')
    actions.add_argument('--sans-historique', action='store_true', help='Veille récente seulement.')
    actions.add_argument('--etat', action='store_true', help='Afficher la progression, sans réseau.')
    actions.add_argument('--familles', action='store_true', help='Afficher les familles préparées et le dernier bilan, sans réseau.')
    actions.add_argument('--plan-telegram', action='store_true', help='Sources publiques à consulter manuellement, sans réseau.')
    actions.add_argument('--importer-notes-telegram', type=Path, help='Valider un lot de notes originales, hors dépôt, sans réseau.')
    actions.add_argument('--audit', action='store_true', help='Contrôler les exports existants, sans les modifier.')
    actions.add_argument('--installer-tache', action='store_true')
    actions.add_argument('--supprimer-tache', action='store_true')
    analyseur.add_argument('--sortie-telegram', type=Path, help='Nouveau fichier JSON privé hors dépôt pour les notes Telegram.')
    analyseur.add_argument('--heure', default='07:00')
    analyseur.add_argument('--minutes', type=int, help='Durée maximale de cette exécution.')
    analyseur.add_argument('--requetes', type=int, help='Nombre maximal de requêtes HTTP, reprises incluses.')
    args = analyseur.parse_args()
    if args.sortie_telegram and not args.importer_notes_telegram:
        analyseur.error('--sortie-telegram est réservé à --importer-notes-telegram.')
    if args.self_test:
        self_test()
    elif args.etat:
        afficher_etat()
    elif args.familles:
        afficher_familles()
    elif args.plan_telegram:
        plan_telegram()
    elif args.importer_notes_telegram:
        if not args.sortie_telegram:
            analyseur.error('--sortie-telegram est obligatoire pour la réception privée.')
        try:
            importer_notes_telegram(args.importer_notes_telegram, args.sortie_telegram)
        except (ValueError, OSError) as erreur:
            analyseur.error(str(erreur))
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
