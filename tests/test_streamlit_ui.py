"""Pruebas de UI headless para login, bootstrap, permisos granulares y las 7 paginas via AppTest."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

from user_store import ALL_PERMISSIONS, authenticate_user, create_user

ROOT = Path(__file__).resolve().parent.parent
APP_FILE = str(ROOT / "app.py")


class TestStreamlitMultipageApp(unittest.TestCase):
    def test_first_run_bootstrap_and_all_seven_pages_as_admin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_users_db = Path(td) / "users.db"
            with patch("user_store.USERS_DB_FILE", tmp_users_db):
                # Sin usuarios: muestra el asistente seguro de primer Administrador
                at_boot = AppTest.from_file(APP_FILE, default_timeout=30).run()
                self.assertFalse(at_boot.exception)
                self.assertIn("Configuración inicial", at_boot.title[0].value)

                # Crear admin real y autenticar sesion
                create_user(
                    username="admin.qa",
                    full_name="Admin QA",
                    email="admin.qa@empresa.com",
                    password="Admin#QaPassword99",
                    role="admin",
                    permissions=list(ALL_PERMISSIONS),
                    must_change_password=False,
                    audit=False,
                )
                ok, _, _, token = authenticate_user(
                    "admin.qa", "Admin#QaPassword99", audit=False
                )
                self.assertTrue(ok)

                # Sin token: muestra pantalla de Login
                at_login = AppTest.from_file(APP_FILE, default_timeout=30).run()
                self.assertFalse(at_login.exception)
                self.assertIn("NetAuto DevNet Studio", at_login.title[0].value)

                # Con token valido de Admin: navega por las 7 paginas sin excepciones
                at = AppTest.from_file(APP_FILE, default_timeout=30)
                at.session_state["local_session_token"] = token
                at.run()
                self.assertFalse(at.exception, f"Overview exception: {at.exception}")

                for page_path in (
                    "app_pages/inventory.py",
                    "app_pages/deploy_vlans.py",
                    "app_pages/port_config.py",
                    "app_pages/backups.py",
                    "app_pages/audit.py",
                    "app_pages/mac_finder.py",
                    "app_pages/compliance_reports.py",
                    "app_pages/automation_alerts.py",
                    "app_pages/lab_logs.py",
                    "app_pages/users_admin.py",
                ):
                    at.switch_page(page_path).run()
                    self.assertFalse(at.exception, f"Exception on {page_path}: {at.exception}")

    def test_custom_limited_user_cannot_access_deploy_or_users_admin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_users_db = Path(td) / "users.db"
            with patch("user_store.USERS_DB_FILE", tmp_users_db):
                create_user(
                    username="practicante",
                    full_name="Practicante Red",
                    email="prac@empresa.com",
                    password="Prac#Password2026",
                    role="custom",
                    permissions=["overview:read", "inventory:read", "restconf:read", "logs:read"],
                    must_change_password=False,
                    audit=False,
                )
                ok, _, _, token = authenticate_user(
                    "practicante", "Prac#Password2026", audit=False
                )
                self.assertTrue(ok)

                at = AppTest.from_file(APP_FILE, default_timeout=30)
                at.session_state["local_session_token"] = token
                at.run()
                self.assertFalse(at.exception)
                # No existe selector ni estado de simulacion en produccion pura
                self.assertNotIn("simulate_mode", at.session_state)

                with self.assertRaises(ValueError):
                    at.switch_page("app_pages/deploy_vlans.py").run()
                with self.assertRaises(ValueError):
                    at.switch_page("app_pages/users_admin.py").run()

                at.switch_page("app_pages/lab_logs.py").run()
                self.assertFalse(at.exception)
                self.assertEqual(list(at.selectbox(key="rc_method").options), ["GET"])

    def test_mandatory_password_change_screen_blocks_navigation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp_users_db = Path(td) / "users.db"
            with patch("user_store.USERS_DB_FILE", tmp_users_db):
                create_user(
                    username="nuevo.op",
                    full_name="Nuevo Operador",
                    email="nuevo@empresa.com",
                    password="Init#Password2026",
                    role="operator",
                    must_change_password=True,
                    audit=False,
                )
                ok, _, _, token = authenticate_user(
                    "nuevo.op", "Init#Password2026", audit=False
                )
                self.assertTrue(ok)

                at = AppTest.from_file(APP_FILE, default_timeout=30)
                at.session_state["local_session_token"] = token
                at.run()
                self.assertFalse(at.exception)
                self.assertIn("Cambio de contraseña obligatorio", at.title[0].value)

    def test_oidc_viewer_and_require_oidc_policy(self) -> None:
        at = AppTest.from_file(APP_FILE, default_timeout=30)
        at.user = {
            "is_logged_in": True,
            "email": "auditor@empresa.com",
            "name": "Auditor Externo",
        }
        at.run()
        self.assertFalse(at.exception)
        with self.assertRaises(ValueError):
            at.switch_page("app_pages/deploy_vlans.py").run()

        with patch.dict(os.environ, {"NETAUTO_REQUIRE_OIDC": "true"}):
            at_oidc = AppTest.from_file(APP_FILE, default_timeout=30).run()
        self.assertFalse(at_oidc.exception)
        self.assertTrue(len(at_oidc.error) >= 1)
        self.assertIn("NETAUTO_REQUIRE_OIDC", at_oidc.error[0].value)


if __name__ == "__main__":
    unittest.main()
