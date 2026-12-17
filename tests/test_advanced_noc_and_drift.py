"""Pruebas de configuracion de puertos, cumplimiento Hardening, Excel (.xlsx), Drift y Telegram."""

from __future__ import annotations

import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from pydantic import ValidationError

from audit_logger import query_audit_events
from compliance_engine import evaluate_device_compliance, evaluate_fleet_compliance
from drivers import build_port_change_artifact, run_port_config
from excel_exporter import build_executive_excel
from models import PortConfigModel, is_potential_uplink
from notifier import load_automation_config, save_automation_config, send_telegram_alert
from scheduler_service import run_backup_and_drift_cycle


class TestPortConfigAndCompliance(unittest.TestCase):
    def test_port_config_model_and_templates(self) -> None:
        cfg_acc = PortConfigModel(
            interface="gi1/0/12",
            mode="access",
            access_vlan=100,
            description="PC_RECEPCION",
            admin_state="up",
            edge_port=True,
        )
        sf_art = build_port_change_artifact("cisco_s300", cfg_acc)
        self.assertIn("switchport access vlan 100", sf_art["preview"])
        self.assertIn("spanning-tree portfast", sf_art["preview"])

        cfg_trk = PortConfigModel(
            interface="GE0/0/24",
            mode="trunk",
            trunk_allowed_vlans="10,100-105,200",
            native_vlan=10,
            description="UPLINK_CORE",
            admin_state="up",
        )
        self.assertTrue(is_potential_uplink(cfg_trk.interface, cfg_trk.description))
        self.assertTrue(is_potential_uplink("Eth-Trunk1", ""))
        hw_art = build_port_change_artifact("huawei", cfg_trk)
        self.assertIn("port trunk allow-pass vlan 10 100 to 105 200", hw_art["preview"])

        with self.assertRaises(ValidationError):
            PortConfigModel(interface="gi1/0/1", mode="trunk", trunk_allowed_vlans="9999")

    def test_mocked_run_port_config_with_diff(self) -> None:
        dev = {"name": "sw-port-01", "host": "10.0.0.10", "device_type": "cisco_s300", "transport": "ssh"}
        creds = {"username": "u", "password": "p", "secret": ""}
        cfg = PortConfigModel(interface="gi1/0/5", mode="access", access_vlan=200, description="VOZ")

        mock_conn = MagicMock()
        mock_conn.__enter__.return_value = mock_conn
        mock_conn.send_config_set.return_value = "ok"
        mock_conn.send_command.side_effect = [
            "interface gi1/0/5\n switchport access vlan 100\nexit\n",
            "interface gi1/0/5\n description VOZ\n switchport access vlan 200\nexit\n",
        ]

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            with (
                patch("drivers.ConnectHandler", return_value=mock_conn),
                patch("drivers.BACKUPS_DIR", root / "backups"),
                patch("net_utils.BACKUPS_DIR", root / "backups"),
                patch("audit_logger.AUDIT_DB_FILE", root / "audit.db"),
                patch("audit_logger.AUDIT_LOG_FILE", root / "audit.jsonl"),
                patch("drivers.safe_save_config", return_value="saved"),
            ):
                res = run_port_config(dev, creds, cfg, actor="noc_op")
        self.assertTrue(res["ok"], res["message"])
        self.assertIn("+ switchport access vlan 200", res["diff"])

    def test_compliance_hardening_scoring_and_excel_export(self) -> None:
        dev_ok = {"name": "sw-hard", "host": "10.0.0.1", "device_type": "cisco_s300", "transport": "ssh"}
        hardened_cfg = (
            "ip ssh server\n"
            "ip ssh password-auth\n"
            "no ip telnet server\n"
            "no ip http server\n"
            "sntp server 10.0.0.100\n"
            "logging host 10.0.0.101\n"
            "banner login ^Acceso autorizado unicamente^\n"
        )
        rep_ok = evaluate_device_compliance(dev_ok, hardened_cfg)
        self.assertEqual(rep_ok["score_pct"], 100.0)
        self.assertEqual(rep_ok["grade"], "Cumple")

        dev_bad = {"name": "sw-weak", "host": "10.0.0.2", "device_type": "huawei", "transport": "telnet"}
        weak_cfg = (
            "telnet server enable\n"
            "http server enable\n"
            "snmp-agent community read public\n"
        )
        rep_bad = evaluate_device_compliance(dev_bad, weak_cfg)
        self.assertLess(rep_bad["score_pct"], 50.0)
        self.assertEqual(rep_bad["grade"], "Crítico")

        # Exportacion ejecutiva Excel (.xlsx multi-hoja)
        fleet_rep = {
            "devices": [rep_ok, rep_bad],
            "avg_score": 50.0,
            "compliant_count": 1,
            "critical_count": 1,
            "missing_backup_count": 0,
        }
        xlsx_bytes = build_executive_excel(
            devices=[dev_ok, dev_bad],
            backup_index={},
            audit_stats={"total": 2, "ok_count": 2, "error_count": 0, "success_rate": 100.0},
            audit_events=[],
            compliance_report=fleet_rep,
            generated_by="admin",
        )
        with zipfile.ZipFile(io.BytesIO(xlsx_bytes)) as zf:
            names = set(zf.namelist())
            self.assertIn("xl/workbook.xml", names)
            self.assertIn("xl/worksheets/sheet1.xml", names)
            self.assertIn("xl/worksheets/sheet4.xml", names)
            wb_xml = zf.read("xl/workbook.xml").decode("utf-8")
            self.assertIn("Resumen_Ejecutivo", wb_xml)
            self.assertIn("Cumplimiento_Hardening", wb_xml)


class TestDriftAndTelegram(unittest.TestCase):
    def test_telegram_notifier_and_drift_detection_cycle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_file = root / "automation_config.json"
            db_file = root / "audit.db"
            backups_dir = root / "backups"

            # Guardar configuracion con Telegram habilitado
            cfg = load_automation_config(cfg_file)
            cfg["telegram"]["enabled"] = True
            cfg["telegram"]["bot_token"] = "12345:FAKE_TOKEN"
            cfg["telegram"]["chat_id"] = "-100999"
            cfg["telegram"]["alert_on_drift"] = True
            save_automation_config(cfg, cfg_file)

            # Crear backup previo en latest/ para provocar Drift real
            (backups_dir / "latest").mkdir(parents=True, exist_ok=True)
            (backups_dir / "latest" / "sw-drift.cfg").write_text("hostname sw-drift\nvlan 10\n", encoding="utf-8")

            mock_conn = MagicMock()
            mock_conn.__enter__.return_value = mock_conn
            mock_conn.send_command.return_value = "hostname sw-drift\nvlan 10\nvlan 999\n"

            mock_http_resp = MagicMock()
            mock_http_resp.ok = True
            mock_http_resp.status_code = 200

            devs = [{"name": "sw-drift", "host": "10.0.0.5", "device_type": "cisco_s300", "transport": "ssh"}]
            with (
                patch("drivers.ConnectHandler", return_value=mock_conn),
                patch("drivers.BACKUPS_DIR", backups_dir),
                patch("net_utils.BACKUPS_DIR", backups_dir),
                patch("audit_logger.AUDIT_DB_FILE", db_file),
                patch("audit_logger.AUDIT_LOG_FILE", root / "audit.jsonl"),
                patch("notifier.requests.post", return_value=mock_http_resp) as mock_post,
            ):
                rep = run_backup_and_drift_cycle(
                    devices=devs,
                    creds_provider=lambda _: {"username": "u", "password": "p", "secret": ""},
                    actor="scheduler",
                    notify_telegram=True,
                    config_path=cfg_file,
                )
                self.assertEqual(rep["ok_count"], 1)
                self.assertEqual(rep["drift_count"], 1)
                self.assertIn("drift", rep["telegram_sent"])
                self.assertTrue(mock_post.called)

                drift_rows = query_audit_events(action="config_drift", db_path=db_file)
                self.assertEqual(len(drift_rows), 1)
                self.assertIn("+vlan 999", drift_rows[0]["details"]["diff"])

                # Prueba directa de send_telegram_alert con caracteres HTML especiales
                tg_ok = send_telegram_alert(
                    "Cambio <config> & test",
                    title="Test",
                    config_path=cfg_file,
                    log_result=False,
                )
                self.assertTrue(tg_ok["ok"])


if __name__ == "__main__":
    unittest.main()
