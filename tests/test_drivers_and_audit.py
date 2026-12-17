"""Pruebas de drivers multiprotocolo, parser TextFSM/regex, rollback y auditoria SQLite."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from audit_logger import get_audit_stats, log_event, query_audit_events
from drivers import (
    build_netconf_vlan_payload,
    build_rollback_plan,
    extract_vlans_from_config,
    parse_vlans_output,
    run_audits_concurrent,
    run_backups_concurrent,
    run_restconf_explorer,
    run_vlan_deploy,
    verify_expected_vlans,
)
from models import VlanIntent, VlanItem


class TestVlanParsingAndXml(unittest.TestCase):
    def test_cisco_sf300_parser_avoids_substring_false_positives(self) -> None:
        raw = (
            "Vlan       Name                   Ports                Type     Authorization\n"
            "---- ----------------- --------------------------- ------------ -------------\n"
            " 1           1          gi1-24,po1-8                 Default      Required\n"
            "100     DATOS_OFICINA   gi1/0/10                     Static       Required\n"
            "200     VOZ_IP          gi1/0/20                     Static       Required\n"
        )
        parsed = parse_vlans_output("cisco_s300", raw)
        ids = {v["id"] for v in parsed}
        self.assertIn(100, ids)
        self.assertIn(200, ids)
        self.assertNotIn(10, ids)

        missing, _ = verify_expected_vlans(
            parsed, VlanIntent(vlans=[VlanItem(id=10, name="GESTION")])
        )
        self.assertEqual(missing, [10])

    def test_huawei_and_restconf_and_netconf_parsers(self) -> None:
        hw_raw = (
            "The total number of vlans is : 3\n"
            "VID  Type    Ports\n"
            "1    common  UT:GE0/0/1(U)\n"
            "100  common  TG:GE0/0/24(U)\n"
            "200  common  TG:GE0/0/24(U)\n"
        )
        hw_ids = {v["id"] for v in parse_vlans_output("huawei", hw_raw)}
        self.assertTrue({100, 200}.issubset(hw_ids))

        rest_json = json.dumps(
            {"Cisco-IOS-XE-vlan:vlan-list": [{"id": 100, "name": "DATOS"}, {"id": 200, "name": "VOZ"}]}
        )
        self.assertEqual(len(parse_vlans_output("iosxe_restconf", rest_json)), 2)

        intent = VlanIntent(vlans=[VlanItem(id=100, name="DATOS"), VlanItem(id=200, name="VOZ")])
        xml_payload = build_netconf_vlan_payload(intent)
        nc_parsed = parse_vlans_output("iosxe_netconf", xml_payload)
        self.assertEqual(nc_parsed, [{"id": 100, "name": "DATOS"}, {"id": 200, "name": "VOZ"}])

    def test_extract_vlans_and_rollback_plan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            snap = Path(td) / "backup.cfg"
            snap.write_text(
                "hostname sw-01\ninterface vlan 10\n name GESTION\nexit\n"
                "interface vlan 100\n name DATOS\nexit\n",
                encoding="utf-8",
            )
            extracted = extract_vlans_from_config("cisco_s300", snap.read_text(encoding="utf-8"))
            self.assertEqual(extracted, [{"id": 10, "name": "GESTION"}, {"id": 100, "name": "DATOS"}])

            plan = build_rollback_plan(
                {"name": "sw-01", "host": "192.168.10.11", "device_type": "cisco_s300"},
                snap,
            )
            self.assertIn("interface vlan 100", plan["artifact"]["preview"])


class TestDriversAndSqliteAudit(unittest.TestCase):
    def test_restconf_explorer_blocks_missing_creds_in_production(self) -> None:
        with self.assertRaises(ValueError):
            run_restconf_explorer(
                host="192.168.10.50",
                port=443,
                endpoint="/restconf/data/ietf-interfaces:interfaces",
                method="GET",
                username="",
                password="",
            )

    def test_mocked_netmiko_deploy_and_post_diff(self) -> None:
        device = {"name": "sw-mock-01", "host": "192.168.10.11", "device_type": "cisco_s300"}
        creds = {"username": "admin", "password": "secret", "secret": ""}
        intent = VlanIntent(vlans=[VlanItem(id=100, name="DATOS")])

        mock_conn = MagicMock()
        mock_conn.__enter__.return_value = mock_conn
        mock_conn.send_config_set.return_value = "config ok"
        mock_conn.send_command.side_effect = [
            "hostname sw-mock-01\ninterface vlan 10\n name GESTION\nexit\n",  # pre backup
            "100  DATOS  gi1/0/1  Static  Required\n",  # show vlan verify
            "hostname sw-mock-01\ninterface vlan 10\n name GESTION\nexit\ninterface vlan 100\n name DATOS\nexit\n",  # post config
        ]

        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            tmp_backups = tmp_root / "backups"
            tmp_db = tmp_root / "audit.db"
            with (
                patch("drivers.ConnectHandler", return_value=mock_conn),
                patch("drivers.BACKUPS_DIR", tmp_backups),
                patch("net_utils.BACKUPS_DIR", tmp_backups),
                patch("audit_logger.AUDIT_DB_FILE", tmp_db),
                patch("audit_logger.AUDIT_LOG_FILE", tmp_root / "audit.jsonl"),
                patch("drivers.safe_save_config", return_value="saved"),
            ):
                res = run_vlan_deploy(
                    device=device,
                    creds=creds,
                    intent=intent,
                    take_backup=True,
                    save_startup=True,
                    actor="tester@empresa.com",
                )
            self.assertTrue(res["ok"], res["message"])
            self.assertGreater(res["changed_lines"], 0)
            self.assertIn("+interface vlan 100", res["diff"])

    def test_concurrent_runners_preserve_order(self) -> None:
        devs = [
            {"name": "sw-a", "host": "10.0.0.1", "device_type": "cisco_s300"},
            {"name": "sw-b", "host": "10.0.0.2", "device_type": "huawei"},
        ]

        def _fake_connect(**kwargs):
            m = MagicMock()
            m.__enter__.return_value = m
            host = kwargs.get("host", "")
            m.send_command.return_value = f"hostname {host}\n100  DATOS  gi1/0/1\n"
            return m

        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            with (
                patch("drivers.ConnectHandler", side_effect=_fake_connect),
                patch("drivers.BACKUPS_DIR", tmp_root / "backups"),
                patch("net_utils.BACKUPS_DIR", tmp_root / "backups"),
                patch("audit_logger.AUDIT_DB_FILE", tmp_root / "audit.db"),
                patch("audit_logger.AUDIT_LOG_FILE", tmp_root / "audit.jsonl"),
            ):
                bk_res = run_backups_concurrent(
                    devs,
                    creds_provider=lambda _: {"username": "u", "password": "p", "secret": ""},
                    max_workers=2,
                    actor="qa",
                )
                au_res = run_audits_concurrent(
                    devs,
                    creds_provider=lambda _: {"username": "u", "password": "p", "secret": ""},
                    max_workers=2,
                    actor="qa",
                )
        self.assertEqual([r["device"] for r in bk_res], ["sw-a", "sw-b"])
        self.assertEqual([r["device"] for r in au_res], ["sw-a", "sw-b"])
        self.assertTrue(all(r["ok"] for r in bk_res))
        self.assertTrue(all(r["ok"] for r in au_res))

    def test_sqlite_audit_filtering_and_stats(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "audit.db"
            log_event(
                action="backup",
                device="sw-1",
                device_type="cisco_s300",
                status="OK",
                message="Backup exitoso",
                actor="alice@empresa.com",
                simulate=False,
                duration_ms=120,
                db_path=db,
            )
            log_event(
                action="deploy_vlans",
                device="sw-2",
                device_type="huawei",
                status="ERROR",
                message="Timeout SSH",
                actor="bob@empresa.com",
                simulate=True,
                duration_ms=500,
                db_path=db,
            )

            only_prod = query_audit_events(simulate=False, db_path=db)
            self.assertEqual(len(only_prod), 1)
            self.assertEqual(only_prod[0]["actor"], "alice@empresa.com")

            search_res = query_audit_events(search="Timeout", db_path=db)
            self.assertEqual(len(search_res), 1)
            self.assertEqual(search_res[0]["device"], "sw-2")

            stats = get_audit_stats(db_path=db)
            self.assertEqual(stats["total"], 2)
            self.assertEqual(stats["ok_count"], 1)
            self.assertEqual(stats["error_count"], 1)
            self.assertEqual(stats["success_rate"], 50.0)


if __name__ == "__main__":
    unittest.main()
