import sys
import unittest
from datetime import timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from mini_soc import (BASE, Event, Thresholds, dashboard_html,  # noqa: E402
                      detect_brute_force, detect_phishing, detect_port_scan,
                      generate_logs, investigate, run_detections)


class TestMiniSoc(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events = generate_logs()
        cls.alerts = run_detections(cls.events)

    def test_tres_regras_disparam(self):
        self.assertEqual({a.rule for a in self.alerts},
                         {"brute-force", "phishing-click", "port-scan"})

    def test_brute_force_alta_com_sucesso_depois(self):
        alert = next(a for a in self.alerts if a.rule == "brute-force")
        self.assertEqual(alert.severity, "alta")
        self.assertEqual(alert.evidence, 42)
        self.assertIn("T1110", alert.mitre_technique)

    def test_ruido_normal_nao_alerta(self):
        # 2 erros de digitação da ana.costa ficam abaixo do limiar.
        noise = [e for e in self.events if e.src_ip == "192.0.2.21"]
        self.assertEqual(detect_brute_force(noise), [])

    def test_limiar_exato(self):
        th = Thresholds(brute_force_failures=5)
        fails = [Event(BASE + timedelta(minutes=i), "auth", "logon_failed",
                       "203.0.113.9", "x", "H", "") for i in range(4)]
        self.assertEqual(detect_brute_force(fails, th), [])
        fails.append(Event(BASE + timedelta(minutes=4), "auth", "logon_failed",
                           "203.0.113.9", "x", "H", ""))
        self.assertEqual(len(detect_brute_force(fails, th)), 1)

    def test_phishing_exige_autenticacao_falhando(self):
        ok = [Event(BASE, "email", "email_received", "198.51.100.1", "ana.costa",
                    "WS", "SPF=pass DKIM=pass DMARC=pass"),
              Event(BASE, "email", "email_click", "198.51.100.1", "ana.costa",
                    "WS", "clique em intranet.exemplo.invalid/x")]
        self.assertEqual(detect_phishing(ok), [])

    def test_port_scan_conta_portas_distintas(self):
        same_port = [Event(BASE + timedelta(seconds=i), "firewall", "port_probe",
                           "198.51.100.5", "", "FW", "deny tcp/22")
                     for i in range(60)]
        self.assertEqual(detect_port_scan(same_port), [])

    def test_investigacao_veredito_e_timeline(self):
        case = investigate(self.events, self.alerts)
        self.assertIn("positivo verdadeiro", case["veredito"])
        kinds = [t["evento"] for t in case["timeline"]]
        self.assertEqual(kinds[0], "brute_force_inicio")
        self.assertIn("logon_success", kinds)
        self.assertIn("group_change", kinds)
        self.assertTrue(any(i.startswith("ip:203.0.113.45") for i in case["iocs"]))

    def test_deterministico_e_sintetico_declarado(self):
        self.assertEqual(generate_logs(), self.events)
        page = dashboard_html(self.events, self.alerts,
                              investigate(self.events, self.alerts))
        self.assertIn("sintéticos", page)
        self.assertIn("T1110", page)


if __name__ == "__main__":
    unittest.main()
