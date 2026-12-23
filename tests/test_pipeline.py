"""Tests du projet. Lancement : python -m unittest discover tests"""
import sys
import unittest
from datetime import date
from pathlib import Path

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import collecte
import controles
import indicateurs
import parc

ARRETE = date(2026, 12, 1)


def faille(cve="CVE-2026-0001", cvss=9.8, epss=0.5, kev=None, publication="2026-10-01"):
    return {"cve_id": cve, "cvss": cvss, "epss": epss, "date_ajout_kev": kev, "date_publication": publication,
            "produits": "PostgreSQL"}


def serveur(ident="SRV-001", criticite=4, expose="Oui"):
    return {"id_serveur": ident, "id_equipe": "E1", "criticite": criticite, "expose_internet": expose}


def constat(detection, correction=None, cve="CVE-2026-0001", ident="SRV-001"):
    return {"id_constat": f"{ident}_{cve}", "id_serveur": ident, "cve_id": cve,
            "date_detection": detection, "date_correction": correction}


def enrichir(constats, failles=None, serveurs=None):
    return indicateurs.enrichir(pd.DataFrame(constats), pd.DataFrame(serveurs or [serveur()]),
                                pd.DataFrame(failles or [faille()]), ARRETE)


class TestIndicateurs(unittest.TestCase):
    def test_score_maximal(self):
        table = enrichir([constat("2026-11-20")], [faille(cvss=10, epss=1, kev="2026-11-01")])
        self.assertAlmostEqual(table.loc[0, "score"], 100)

    def test_score_sans_epss_ni_kev(self):
        table = enrichir([constat("2026-11-20")], [faille(cvss=8, epss=None)], [serveur(criticite=1, expose="Non")])
        self.assertAlmostEqual(table.loc[0, "score"], 24)

    def test_retard_seulement_apres_echeance(self):
        # Faille critique : 30 jours. Détectée le 1er novembre, elle expire le 1er décembre inclus.
        self.assertFalse(enrichir([constat("2026-11-01")]).loc[0, "en_retard"])
        self.assertTrue(enrichir([constat("2026-10-31")]).loc[0, "en_retard"])

    def test_kev_reduit_le_delai(self):
        table = enrichir([constat("2026-11-10")], [faille(kev="2026-11-12")])
        self.assertEqual(table.loc[0, "echeance"], pd.Timestamp("2026-11-26"))
        self.assertTrue(table.loc[0, "en_retard"])

    def test_kev_tardif_ne_rallonge_pas_le_delai(self):
        table = enrichir([constat("2026-10-01")], [faille(kev="2026-11-28")])
        self.assertEqual(table.loc[0, "echeance"], pd.Timestamp("2026-10-31"))

    def test_taux_de_respect(self):
        failles = [faille(f"CVE-2026-000{i}") for i in range(1, 5)]
        table = enrichir([
            constat("2026-10-01", "2026-10-10", "CVE-2026-0001"),  # à temps
            constat("2026-10-01", "2026-11-20", "CVE-2026-0002"),  # corrigée trop tard
            constat("2026-10-01", None, "CVE-2026-0003"),          # ouverte et en retard
            constat("2026-11-25", None, "CVE-2026-0004"),          # encore dans les temps, pas comptée
        ], failles)
        self.assertAlmostEqual(indicateurs.calculer(table, ARRETE)["taux_respect"], 1 / 3, places=3)


class TestParc(unittest.TestCase):
    def setUp(self):
        self.serveurs = parc.creer_serveurs()
        self.failles = pd.DataFrame([faille(f"CVE-2026-{i:04d}", 7 + i % 4) for i in range(40)])

    def test_200_serveurs_uniques(self):
        self.assertEqual(self.serveurs["id_serveur"].nunique(), 200)

    def test_le_passe_ne_change_pas(self):
        avant = parc.creer_constats(self.serveurs, self.failles, date(2026, 11, 1)).set_index("id_constat")
        apres = parc.creer_constats(self.serveurs, self.failles, date(2026, 12, 1)).set_index("id_constat")
        self.assertTrue(set(avant.index) <= set(apres.index))
        corriges = avant.dropna(subset=["date_correction"])
        self.assertTrue((apres.loc[corriges.index, "date_correction"] == corriges["date_correction"]).all())

    def test_pas_de_date_future(self):
        constats = parc.creer_constats(self.serveurs, self.failles, ARRETE)
        self.assertLessEqual(constats["date_correction"].dropna().max(), ARRETE.isoformat())


    def test_faille_exploitee_suivie_meme_si_note_basse(self):
        self.assertIsNone(parc.date_de_recherche(faille(cvss=5.5), 0.01, 0.35))
        self.assertEqual(parc.date_de_recherche(faille(cvss=5.5, kev="2026-11-12"), 0.01, 0.35), date(2026, 11, 12))

    def test_alerte_kev_ne_reecrit_pas_le_passe(self):
        # Un serveur trouvé grâce à l'alerte KEV est daté de l'alerte, pas de la publication.
        self.assertEqual(parc.date_de_recherche(faille(kev="2026-11-12"), 0.20, 0.04), date(2026, 11, 12))


class TestControles(unittest.TestCase):
    ETAT = {"epss_date_scores": "2026-12-01", "kev_derniere_collecte": "2026-12-01T05:00:00",
            "nvd_derniere_collecte": "2026-12-01T05:00:00"}

    def controler(self, constats, etat=None):
        serveurs, failles = parc.creer_serveurs(), pd.DataFrame([faille()])
        bilan = controles.controler(parc.creer_equipes(), serveurs, failles, failles, pd.DataFrame(constats),
                                    pd.DataFrame(columns=["date_arrete"]), etat or self.ETAT, ARRETE)
        return bilan.set_index("controle")["resultat"]

    def test_tout_est_conforme(self):
        self.assertEqual(set(self.controler([constat("2026-11-01", "2026-11-05")])), {"Conforme"})

    def test_doublon_detecte(self):
        self.assertEqual(self.controler([constat("2026-11-01", "2026-11-05")] * 2)["Lignes en double"], "Alerte")

    def test_serveur_inconnu_detecte(self):
        resultat = self.controler([constat("2026-11-01", "2026-11-05", ident="SRV-999")])
        self.assertEqual(resultat["Constats sans serveur ou sans faille"], "Alerte")

    def test_dates_inversees_detectees(self):
        resultat = self.controler([constat("2026-11-05", "2026-11-01")])
        self.assertEqual(resultat["Corrections datées avant la détection"], "Alerte")

    def test_source_perimee_detectee(self):
        resultat = self.controler([constat("2026-11-01", "2026-11-05")], {**self.ETAT, "epss_date_scores": "2026-11-20"})
        self.assertEqual(resultat["Âge des scores EPSS"], "Alerte")


class TestCollecte(unittest.TestCase):
    def test_produit_hote_ignore(self):
        cpe = "cpe:2.3:o:microsoft:windows_server_2022"
        def configuration(vulnerable):
            return {"configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": vulnerable, "criteria": cpe + ":-:*"}]}]}]}
        self.assertTrue(collecte.produit_vulnerable(configuration(True), cpe))
        self.assertFalse(collecte.produit_vulnerable(configuration(False), cpe))

    def test_cvss_prefere_analyse_primaire(self):
        metriques = {"cvssMetricV31": [{"type": "Secondary", "cvssData": {"baseScore": 5.0}},
                                       {"type": "Primary", "cvssData": {"baseScore": 9.8}}]}
        self.assertEqual(collecte.lire_cvss(metriques), 9.8)

    def test_periodes_de_120_jours_maximum(self):
        periodes = list(collecte.periodes_nvd(None, pd.Timestamp("2026-12-23").to_pydatetime()))
        self.assertEqual(len(periodes), 3)


if __name__ == "__main__":
    unittest.main()
