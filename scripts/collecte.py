"""Récupère les données publiques : NVD (gravité), CISA KEV (exploitation avérée), EPSS (probabilité)."""
import gzip
import io
import json
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

import pandas as pd

import config

FORMAT_NVD = "%Y-%m-%dT%H:%M:%S.000"
COLONNES_NVD = ["cve_id", "date_publication", "date_modification", "cvss", "produits", "description"]


def telecharger(url, essais=4):
    """Télécharge une adresse et réessaie si le site est momentanément indisponible."""
    for essai in range(1, essais + 1):
        try:
            requete = urllib.request.Request(url, headers={"User-Agent": "suivi-vulnerabilites"})
            with urllib.request.urlopen(requete, timeout=90) as reponse:
                return reponse.read()
        except OSError as erreur:
            if essai == essais:
                raise
            print(f"  essai {essai} raté ({erreur}), nouvelle tentative")
            time.sleep(10 * essai)


# --- NVD ---------------------------------------------------------------------

def lire_cvss(metriques):
    """Renvoie la note CVSS, en préférant la version 3.1 et l'analyse du NVD."""
    for version in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40"):
        notes = sorted(metriques.get(version, []), key=lambda m: m["type"] != "Primary")
        if notes:
            return notes[0]["cvssData"]["baseScore"]
    return None


def produit_vulnerable(faille, cpe):
    """Vrai si le produit est lui-même vulnérable, et pas seulement cité comme système hôte."""
    for configuration in faille.get("configurations", []):
        for noeud in configuration["nodes"]:
            for regle in noeud["cpeMatch"]:
                if regle["vulnerable"] and regle["criteria"].startswith(cpe + ":"):
                    return True
    return False


def interroger_nvd(cpe, parametres):
    """Parcourt toutes les pages de résultats du NVD pour un produit."""
    failles, debut = [], 0
    while True:
        requete = {"virtualMatchString": cpe, "startIndex": debut, **parametres}
        page = json.loads(telecharger(config.URL_NVD + "?" + urllib.parse.urlencode(requete)))
        failles += [v["cve"] for v in page["vulnerabilities"]]
        debut += page["resultsPerPage"]
        time.sleep(config.PAUSE_NVD)
        if debut >= page["totalResults"] or page["resultsPerPage"] == 0:
            return failles


def periodes_nvd(derniere_collecte, maintenant):
    """Premier passage : tout depuis le début du suivi. Ensuite : seulement ce qui a changé.

    Le NVD refuse les périodes de plus de 120 jours, d'où le découpage.
    """
    if derniere_collecte:
        prefixe, debut = "lastMod", datetime.fromisoformat(derniere_collecte) - timedelta(days=1)
    else:
        prefixe, debut = "pub", datetime.fromisoformat(config.DEBUT_SUIVI)
    while debut < maintenant:
        fin = min(debut + timedelta(days=119), maintenant)
        yield {f"{prefixe}StartDate": debut.strftime(FORMAT_NVD), f"{prefixe}EndDate": fin.strftime(FORMAT_NVD)}
        debut = fin


def collecter_nvd(connues, derniere_collecte):
    """Met à jour la table des failles déjà connues avec les nouveautés du NVD."""
    maintenant = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    table = {ligne["cve_id"]: ligne for ligne in connues.to_dict("records")}
    for produit, reglage in config.PRODUITS.items():
        nombre = 0
        for periode in periodes_nvd(derniere_collecte, maintenant):
            for faille in interroger_nvd(reglage["cpe"], periode):
                cve = faille["id"]
                if faille["published"][:10] < config.DEBUT_SUIVI:
                    continue
                if faille.get("vulnStatus") == "Rejected":
                    table.pop(cve, None)
                    continue
                if not produit_vulnerable(faille, reglage["cpe"]):
                    continue
                produits = set(filter(None, str(table.get(cve, {}).get("produits", "")).split(";"))) | {produit}
                description = next((d["value"] for d in faille["descriptions"] if d["lang"] == "en"), "")
                table[cve] = {
                    "cve_id": cve,
                    "date_publication": faille["published"][:10],
                    "date_modification": faille["lastModified"][:10],
                    "cvss": lire_cvss(faille.get("metrics", {})),
                    "produits": ";".join(sorted(produits)),
                    "description": " ".join(description.split())[:200],
                }
                nombre += 1
        print(f"  NVD {produit} : {nombre} failles lues")
    resultat = pd.DataFrame(table.values(), columns=COLONNES_NVD).sort_values("cve_id")
    return resultat, maintenant.isoformat()


# --- KEV et EPSS -------------------------------------------------------------

def collecter_kev():
    """Liste CISA des failles réellement utilisées par des attaquants."""
    kev = pd.read_csv(io.BytesIO(telecharger(config.URL_KEV)))
    kev = kev.rename(columns={"cveID": "cve_id", "dateAdded": "date_ajout_kev"})
    kev["rancongiciel"] = (kev["knownRansomwareCampaignUse"] == "Known").map({True: "Oui", False: "Non"})
    return kev[["cve_id", "date_ajout_kev", "rancongiciel"]]


def collecter_epss():
    """Probabilité, pour chaque faille, d'être exploitée dans les 30 jours. Renvoie aussi la date du calcul."""
    texte = gzip.decompress(telecharger(config.URL_EPSS)).decode()
    entete, _, contenu = texte.partition("\n")
    date_scores = entete.split("score_date:")[1][:10]
    epss = pd.read_csv(io.StringIO(contenu)).rename(columns={"cve": "cve_id"})
    return epss[["cve_id", "epss"]], date_scores
