"""Contrôles de qualité lancés chaque jour avant de publier les données du rapport."""
from datetime import date

import pandas as pd

import parc


def age_en_jours(jour, arrete):
    return (arrete - date.fromisoformat(jour[:10])).days


def controler(equipes, serveurs, toutes_failles, failles, constats, historique, etat, arrete):
    """Renvoie une ligne par contrôle, avec la valeur mesurée, le maximum accepté et le résultat."""
    lignes = []

    def verifier(famille, controle, valeur, maximum, unite):
        lignes.append({
            "date_controle": arrete.isoformat(),
            "famille": famille,
            "controle": controle,
            "valeur": round(float(valeur), 2),
            "maximum": maximum,
            "unite": unite,
            "resultat": "Conforme" if valeur <= maximum else "Alerte",
        })

    # Fraîcheur : les sources ont-elles bien été mises à jour ?
    verifier("Fraîcheur", "Âge des scores EPSS", age_en_jours(etat["epss_date_scores"], arrete), 2, "jours")
    verifier("Fraîcheur", "Âge de la liste CISA KEV", age_en_jours(etat["kev_derniere_collecte"], arrete), 1, "jours")
    verifier("Fraîcheur", "Âge des données NVD", age_en_jours(etat["nvd_derniere_collecte"], arrete), 1, "jours")

    # Complétude : manque-t-il des informations ?
    verifier("Complétude", "Failles sans note CVSS", toutes_failles["cvss"].isna().mean() * 100, 5, "%")
    verifier("Complétude", "Failles suivies sans score EPSS", failles["epss"].isna().mean() * 100, 2, "%")
    verifier("Complétude", "Serveurs manquants", abs(parc.NOMBRE_SERVEURS - len(serveurs)), 0, "lignes")

    # Unicité : une ligne en double fausserait tous les totaux.
    doublons = (constats["id_constat"].duplicated().sum() + failles["cve_id"].duplicated().sum()
                + serveurs["id_serveur"].duplicated().sum())
    verifier("Unicité", "Lignes en double", doublons, 0, "lignes")

    # Cohérence : les tables se correspondent-elles, les dates sont-elles possibles ?
    orphelins = (~constats["id_serveur"].isin(serveurs["id_serveur"])).sum() + (~constats["cve_id"].isin(failles["cve_id"])).sum()
    verifier("Cohérence", "Constats sans serveur ou sans faille", orphelins, 0, "lignes")
    verifier("Cohérence", "Serveurs sans équipe", (~serveurs["id_equipe"].isin(equipes["id_equipe"])).sum(), 0, "lignes")
    corriges = constats.dropna(subset=["date_correction"])
    verifier("Cohérence", "Corrections datées avant la détection",
             (corriges["date_correction"] < corriges["date_detection"]).sum(), 0, "lignes")
    verifier("Cohérence", "Notes CVSS hors de 0 à 10", (~toutes_failles["cvss"].dropna().between(0, 10)).sum(), 0, "lignes")

    # Volume : une variation brutale signale souvent un problème de collecte.
    precedents = historique[historique["date_arrete"] < arrete.isoformat()]
    variation = 0
    if len(precedents):
        avant = precedents.iloc[-1]["constats_total"]
        variation = abs(len(constats) - avant) / avant * 100
    verifier("Volume", "Variation du nombre de constats depuis le dernier passage", variation, 10, "%")
    return pd.DataFrame(lignes)
