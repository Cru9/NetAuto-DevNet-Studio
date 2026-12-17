"""Pruebas unitarias de modelos Pydantic, utilidades atomicas, plantillas Jinja2 y RBAC."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pydantic import ValidationError

from auth_rbac import resolve_role_for_email
from models import DeviceModel, RestconfRequestModel, VlanIntent, VlanItem
from net_utils import atomic_write_text, prune_device_backups, render_template, retry_transient


class TestModels(unittest.TestCase):
    def test_device_model_valid_ip_and_fqdn(self) -> None:
        dev_ip = DeviceModel(
            name="sw-piso1-01",
            host="192.168.10.11",
            device_type="cisco_s300",
            cred_prefix="cisco",
        )
        self.assertEqual(dev_ip.cred_prefix, "CISCO")
        self.assertTrue(dev_ip.verify_ssl)

        dev_fqdn = DeviceModel(
            name="rtr-edge-01",
            host="sandbox-iosxe-latest-1.cisco.com",
            device_type="iosxe_restconf",
            port=443,
            verify_ssl=False,
        )
        self.assertFalse(dev_fqdn.verify_ssl)

    def test_device_model_rejects_invalid_name_or_host(self) -> None:
        with self.assertRaises(ValidationError):
            DeviceModel(name="sw con espacios", host="192.168.10.11", device_type="cisco_s300")
        with self.assertRaises(ValidationError):
            DeviceModel(name="sw-01", host="no-es-fqdn", device_type="huawei")

    def test_vlan_intent_validation_rules(self) -> None:
        intent = VlanIntent(vlans=[VlanItem(id=100, name="DATOS_OFICINA"), VlanItem(id=200, name="VOZ_IP")])
        self.assertEqual(len(intent.vlans), 2)

        # Rechaza duplicados
        with self.assertRaises(ValidationError):
            VlanIntent(vlans=[VlanItem(id=100, name="A"), VlanItem(id=100, name="B")])

        # Rechaza VLAN 1 y espacios
        with self.assertRaises(ValidationError):
            VlanItem(id=1, name="DEFAULT")
        with self.assertRaises(ValidationError):
            VlanItem(id=10, name="CON ESPACIO")

    def test_restconf_request_model_security(self) -> None:
        req = RestconfRequestModel(
            host="10.0.0.1",
            port=443,
            method="GET",
            endpoint="restconf/data/ietf-interfaces:interfaces",
        )
        self.assertEqual(req.endpoint, "/restconf/data/ietf-interfaces:interfaces")

        # Rechaza esquemas o rutas fuera de /restconf/
        with self.assertRaises(ValidationError):
            RestconfRequestModel(host="https://10.0.0.1", endpoint="/restconf/data/x")
        with self.assertRaises(ValidationError):
            RestconfRequestModel(host="10.0.0.1", endpoint="/admin/shutdown")
        with self.assertRaises(ValidationError):
            RestconfRequestModel(host="10.0.0.1", endpoint="/restconf/../etc/passwd")


class TestUtilsAndRbac(unittest.TestCase):
    def test_atomic_write_and_backup_retention(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            target = base / "inventory.yaml"
            atomic_write_text(target, "devices: []\n")
            self.assertEqual(target.read_text(encoding="utf-8"), "devices: []\n")

            # Retencion de backups
            dev_dir = base / "sw-test"
            dev_dir.mkdir(parents=True, exist_ok=True)
            for idx in range(5):
                cfg = dev_dir / f"2026-01-0{idx + 1}_00-00-00.cfg"
                cfg.write_text(f"v{idx}", encoding="utf-8")
                cfg.with_suffix(".diff").write_text("diff", encoding="utf-8")

            with patch("net_utils.BACKUPS_DIR", base):
                removed = prune_device_backups("sw-test", keep_last=2)
            self.assertEqual(removed, 3)
            self.assertEqual(len(list(dev_dir.glob("*.cfg"))), 2)

    def test_retry_transient_succeeds_after_failure(self) -> None:
        calls = {"n": 0}

        def flaky() -> str:
            calls["n"] += 1
            if calls["n"] == 1:
                raise TimeoutError("transient timeout")
            return "ok"

        self.assertEqual(retry_transient(flaky, attempts=2, base_delay=0.01), "ok")
        self.assertEqual(calls["n"], 2)

    def test_render_jinja_templates_multivendor(self) -> None:
        ctx = {"vlans": [{"id": 100, "name": "DATOS"}]}
        sf300_cmds = render_template("cisco_s300", "vlans.j2", ctx)
        hw_cmds = render_template("huawei", "vlans.j2", ctx)
        self.assertIn("vlan database", sf300_cmds)
        self.assertIn("interface vlan 100", sf300_cmds)
        self.assertIn("vlan 100", hw_cmds)
        self.assertIn("description DATOS", hw_cmds)

    def test_rbac_role_resolution(self) -> None:
        cfg = {
            "default_role": "viewer",
            "admins": ["admin@empresa.com"],
            "operators": ["noc@empresa.com"],
        }
        self.assertEqual(resolve_role_for_email("ADMIN@empresa.com", cfg), "admin")
        self.assertEqual(resolve_role_for_email("noc@empresa.com", cfg), "operator")
        self.assertEqual(resolve_role_for_email("otro@empresa.com", cfg), "viewer")


if __name__ == "__main__":
    unittest.main()
