"""Mise à jour quotidienne : collecte, simulation du parc, contrôles, historique.

Usage : python scripts/pipeline.py               mise à jour complète
        python scripts/pipeline.py --hors-ligne  recalcul sans rien télécharger
"""
import json
import sys
from datetime import datetime, timezone

import pandas as pd

import collecte
import config
import controles
import indicateurs
import parc

SOURCES = config.DOSSIER_DATA / "sources"


def lire(chemin, colonnes=None):
    return pd.read_csv(chemin) if chemin.exists() else pd.DataFrame(columns=colonnes)


def ecrire(table, chemin):
    table.to_csv(chemin, index=False, lineterminator="\n")


def mettre_a_jour_sources(etat):
    """Télécharge chaque source. Si l'une échoue, on garde la version précédente et un contrôle passera en alerte."""
    maintenant = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0).isoformat()

    def nvd():
        connues = lire(SOURCES / "nvd.csv", collecte.COLONNES_NVD)
        table, etat["nvd_derniere_collecte"] = collecte.collecter_nvd(connues, etat.get("nvd_derniere_collecte"))
        ecrire(table, SOURCES / "nvd.csv")

    def kev():
        ecrire(collecte.collecter_kev(), SOURCES / "kev.csv")
        etat["kev_derniere_collecte"] = maintenant

    def epss():
        scores, date_scores = collecte.collecter_epss()
        connues = lire(SOURCES / "nvd.csv", collecte.COLONNES_NVD)
        ecrire(scores[scores["cve_id"].isin(connues["cve_id"])], SOURCES / "epss.csv")
        etat["epss_date_scores"] = date_scores

    for nom, tache in (("NVD", nvd), ("KEV", kev), ("EPSS", epss)):
        try:
            tache()
            print(f"{nom} : à jour")
        except Exception as erreur:  # une source en panne ne doit pas bloquer les autres
            print(f"{nom} : échec, on garde les données précédentes ({erreur})")


def preparer(arrete):
    """Construit les tables du rapport à partir des sources."""
    toutes = pd.read_csv(SOURCES / "nvd.csv")
    kev = pd.read_csv(SOURCES / "kev.csv")
    epss = pd.read_csv(SOURCES / "epss.csv")

    failles = toutes.merge(epss, on="cve_id", how="left").merge(kev, on="cve_id", how="left")
    failles = failles[(failles["cvss"] >= config.CVSS_MINIMUM) | (failles["cvss"].notna() & failles["date_ajout_kev"].notna())]
    equipes, serveurs = parc.creer_equipes(), parc.creer_serveurs()
    constats = parc.creer_constats(serveurs, failles, arrete)

    failles = failles[failles["cve_id"].isin(constats["cve_id"])].copy()
    failles["rancongiciel"] = failles["rancongiciel"].fillna("Non")
    failles["gravite"] = failles["cvss"].map(parc.gravite)
    failles["lien"] = "https://nvd.nist.gov/vuln/detail/" + failles["cve_id"]
    failles = failles[["cve_id", "date_publication", "cvss", "gravite", "epss", "date_ajout_kev", "rancongiciel",
                       "produits", "description", "lien"]]
    return toutes, equipes, serveurs, failles, constats


def main():
    hors_ligne = "--hors-ligne" in sys.argv
    SOURCES.mkdir(parents=True, exist_ok=True)
    chemin_etat = SOURCES / "etat.json"
    etat = json.loads(chemin_etat.read_text()) if chemin_etat.exists() else {}
    if not hors_ligne:
        mettre_a_jour_sources(etat)
        chemin_etat.write_text(json.dumps(etat, indent=2) + "\n")

    arrete = datetime.now(timezone.utc).date()
    if hors_ligne and "kev_derniere_collecte" in etat:
        arrete = datetime.fromisoformat(etat["kev_derniere_collecte"]).date()

    toutes, equipes, serveurs, failles, constats = preparer(arrete)

    historique = lire(config.DOSSIER_DATA / "historique.csv", ["date_arrete"])
    bilan = controles.controler(equipes, serveurs, toutes, failles, constats, historique, etat, arrete)
    ligne = indicateurs.calculer(indicateurs.enrichir(constats, serveurs, failles, arrete), arrete)
    ligne["constats_total"] = len(constats)
    ligne["controles_en_alerte"] = int((bilan["resultat"] == "Alerte").sum())
    # Une seule ligne par jour : un deuxième passage remplace le premier.
    historique = historique[historique["date_arrete"] != ligne["date_arrete"]]
    historique = pd.concat([historique, pd.DataFrame([ligne])]).sort_values("date_arrete")

    for nom, table in (("equipes", equipes), ("serveurs", serveurs), ("vulnerabilites", failles),
                       ("constats", constats), ("controles", bilan), ("historique", historique)):
        ecrire(table, config.DOSSIER_DATA / f"{nom}.csv")

    print(f"\nDonnées arrêtées au {arrete}")
    print("\n".join(f"  {cle} : {valeur}" for cle, valeur in ligne.items()))
    print(bilan[["controle", "valeur", "maximum", "unite", "resultat"]].to_string(index=False))

    # Un doublon ou une incohérence fausse les chiffres : dans ce cas on refuse de publier.
    bloquants = bilan[(bilan["resultat"] == "Alerte") & bilan["famille"].isin(["Unicité", "Cohérence"])]
    if len(bloquants):
        sys.exit("Publication refusée : des contrôles bloquants sont en alerte.")


if __name__ == "__main__":
    main()
