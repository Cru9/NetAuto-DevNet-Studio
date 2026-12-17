"""Pruebas unitarias del sistema de usuarios, bcrypt, lockout, sesiones y permisos granulares."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from user_store import (
    ALL_PERMISSIONS,
    MAX_FAILED_ATTEMPTS,
    admin_reset_password,
    authenticate_user,
    change_own_password,
    count_active_sessions,
    create_user,
    delete_user,
    generate_strong_password,
    revoke_session_token,
    unlock_user,
    update_user,
    validate_password_strength,
    validate_session_token,
)


class TestUserStoreSecurity(unittest.TestCase):
    def test_password_strength_and_generator(self) -> None:
        self.assertTrue(len(validate_password_strength("corta")) > 0)
        self.assertTrue(len(validate_password_strength("solominusculas123!")) > 0)
        self.assertEqual(validate_password_strength("Segura#2026Net"), [])
        gen = generate_strong_password(16)
        self.assertEqual(len(gen), 16)
        self.assertEqual(validate_password_strength(gen), [])

    def test_create_auth_session_and_logout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "users.db"
            admin = create_user(
                username="admin.red",
                full_name="Admin Principal",
                email="admin@empresa.com",
                password="Admin#Password99",
                role="admin",
                permissions=list(ALL_PERMISSIONS),
                must_change_password=False,
                db_path=db,
                audit=False,
            )
            self.assertEqual(admin["username"], "admin.red")

            # Login por username y por email
            ok, _, user, token = authenticate_user(
                "admin@empresa.com", "Admin#Password99", db_path=db, audit=False
            )
            self.assertTrue(ok)
            self.assertIsNotNone(user)
            self.assertTrue(len(token) > 20)
            self.assertEqual(count_active_sessions(db_path=db), 1)

            # Token valido y luego revocado
            self.assertIsNotNone(validate_session_token(token, db_path=db))
            revoke_session_token(token, actor="admin.red", db_path=db, audit=False)
            self.assertIsNone(validate_session_token(token, db_path=db))
            self.assertEqual(count_active_sessions(db_path=db), 0)

    def test_brute_force_lockout_and_admin_unlock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "users.db"
            user = create_user(
                username="operador1",
                full_name="Operador NOC",
                email="noc@empresa.com",
                password="Noc#Password2026",
                role="operator",
                must_change_password=False,
                db_path=db,
                audit=False,
            )

            for _ in range(MAX_FAILED_ATTEMPTS):
                ok, msg, _, _ = authenticate_user(
                    "operador1", "Wrong#Pass999", db_path=db, audit=False
                )
                self.assertFalse(ok)

            # Incluso con la contrasena correcta queda bloqueado
            ok_locked, msg_locked, _, _ = authenticate_user(
                "operador1", "Noc#Password2026", db_path=db, audit=False
            )
            self.assertFalse(ok_locked)
            self.assertIn("bloqueada", msg_locked.lower())

            # Admin desbloquea -> puede entrar de nuevo
            unlock_user(user["id"], actor="admin.red", db_path=db, audit=False)
            ok_after, _, _, _ = authenticate_user(
                "operador1", "Noc#Password2026", db_path=db, audit=False
            )
            self.assertTrue(ok_after)

    def test_password_reset_revokes_sessions_and_protects_last_admin(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "users.db"
            admin = create_user(
                username="rootadmin",
                full_name="Root Admin",
                email="root@empresa.com",
                password="Root#Password2026",
                role="admin",
                must_change_password=False,
                db_path=db,
                audit=False,
            )
            # Proteccion del ultimo admin: no se puede desactivar ni eliminar
            with self.assertRaises(ValueError):
                update_user(
                    admin["id"],
                    full_name="Root Admin",
                    email="root@empresa.com",
                    role="admin",
                    permissions=list(ALL_PERMISSIONS),
                    is_active=False,
                    db_path=db,
                    audit=False,
                )
            with self.assertRaises(ValueError):
                delete_user(admin["id"], db_path=db, audit=False)

            # Crear segundo usuario y probar reset + cambio obligatorio
            u2 = create_user(
                username="tecnico.lab",
                full_name="Tecnico Lab",
                email="lab@empresa.com",
                password="Temp#Password2026",
                role="custom",
                permissions=["overview:read", "inventory:read", "backup:read"],
                must_change_password=True,
                db_path=db,
                audit=False,
            )
            self.assertNotIn("deploy:execute", u2["permissions"])

            ok, _, logged, token = authenticate_user(
                "tecnico.lab", "Temp#Password2026", db_path=db, audit=False
            )
            self.assertTrue(ok)
            assert logged is not None
            self.assertTrue(logged["must_change_password"])

            # Admin restablece contrasena -> sesion anterior se invalida
            admin_reset_password(
                u2["id"], "Reset#Password2026", require_change=True, db_path=db, audit=False
            )
            self.assertIsNone(validate_session_token(token, db_path=db))

            # Usuario cambia su propia contrasena -> limpia must_change_password
            rotated = change_own_password(
                u2["id"], "Reset#Password2026", "Personal#Pass2026", db_path=db, audit=False
            )
            self.assertFalse(rotated["must_change_password"])

    def test_seed_demo_environment_creates_accounts_backups_and_logs(self) -> None:
        from audit_logger import query_audit_events
        from seed_demo import ensure_demo_environment

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            u_db = root / "users.db"
            a_db = root / "audit.db"
            b_dir = root / "backups"

            summary = ensure_demo_environment(users_db=u_db, audit_db=a_db, backups_dir=b_dir)
            self.assertEqual(summary["created_users"], 3)
            self.assertEqual(summary["created_backups"], 4)
            self.assertGreaterEqual(summary["created_events"], 8)

            # Verificar login del Admin Demo
            ok, _, user, _ = authenticate_user("admin", "DevNet#Demo2026", db_path=u_db, audit=False)
            self.assertTrue(ok)
            assert user is not None
            self.assertEqual(user["role"], "admin")
            self.assertGreaterEqual(len(query_audit_events(limit=20, db_path=a_db)), 8)


if __name__ == "__main__":
    unittest.main()
