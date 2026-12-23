"""Recalcule les indicateurs du rapport en Python.

Power BI fait les mêmes calculs en DAX. Comparer les deux permet de repérer une erreur
de formule ou un rapport qui n'a pas été actualisé.
"""
import pandas as pd

import config


def enrichir(constats, serveurs, failles, arrete):
    """Ajoute à chaque constat son échéance, son retard éventuel et son score de priorité."""
    table = constats.merge(serveurs, on="id_serveur").merge(failles, on="cve_id")
    for colonne in ("date_detection", "date_correction", "date_ajout_kev"):
        table[colonne] = pd.to_datetime(table[colonne])
    exploitee = table["date_ajout_kev"].notna()

    delai = table["cvss"].ge(9).map({True: config.DELAIS["Critique"], False: config.DELAIS["Élevée"]})
    echeance = table["date_detection"] + pd.to_timedelta(delai, unit="D")
    depart_kev = table[["date_detection", "date_ajout_kev"]].max(axis=1)
    echeance_kev = depart_kev + pd.Timedelta(days=config.DELAIS["KEV"])
    # Pour une faille KEV, on garde la date la plus proche des deux.
    table["echeance"] = echeance.where(~exploitee | (echeance < echeance_kev), echeance_kev)

    table["ouverte"] = table["date_correction"].isna()
    table["en_retard"] = table["ouverte"] & (table["echeance"] < pd.Timestamp(arrete))
    table["exploitee"] = exploitee
    points = config.POINTS
    table["score"] = (
        table["cvss"] / 10 * points["gravite"]
        + pd.to_numeric(table["epss"]).fillna(0) * points["probabilite"]
        + exploitee * points["exploitation"]
        + (table["criticite"] - 1) / 3 * points["criticite"]
        + table["expose_internet"].eq("Oui") * points["exposition"]
    )
    return table


def calculer(table, arrete):
    """Les indicateurs du jour, une seule ligne."""
    ouvertes = table[table["ouverte"]]
    corrigees = table[~table["ouverte"]]
    # Taux de respect : corrigées à temps, sur toutes celles dont on connaît déjà l'issue.
    a_temps = (corrigees["date_correction"] <= corrigees["echeance"]).sum()
    jugees = len(corrigees) + ouvertes["en_retard"].sum()
    recentes = corrigees["date_correction"] > pd.Timestamp(arrete) - pd.Timedelta(days=30)
    return {
        "date_arrete": pd.Timestamp(arrete).date().isoformat(),
        "failles_ouvertes": len(ouvertes),
        "failles_en_retard": int(ouvertes["en_retard"].sum()),
        "failles_exploitees_ouvertes": int(ouvertes["exploitee"].sum()),
        "failles_prioritaires": int((ouvertes["score"] >= config.SEUIL_PRIORITAIRE).sum()),
        "serveurs_a_traiter": int(ouvertes.loc[ouvertes["score"] >= config.SEUIL_PRIORITAIRE, "id_serveur"].nunique()),
        "corrigees_30_jours": int(recentes.sum()),
        "delai_moyen_jours": round((corrigees["date_correction"] - corrigees["date_detection"]).dt.days.mean(), 2),
        "taux_respect": round(a_temps / jugees, 4),
    }
