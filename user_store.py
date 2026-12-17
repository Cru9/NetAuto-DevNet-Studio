"""Motor seguro de usuarios, sesiones y permisos granulares (SQLite WAL + bcrypt)."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
import string
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import bcrypt

from audit_logger import log_event
from net_utils import BASE_DIR

USERS_DB_FILE = BASE_DIR / "logs" / "users.db"

_USERS_LOCK = threading.Lock()
_INITIALIZED_USER_DBS: set[Path] = set()

MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15
DEFAULT_SESSION_HOURS = 8
BCRYPT_ROUNDS = 12

# Catalogo completo de permisos granulares del sistema
PERMISSIONS_CATALOG: dict[str, dict[str, str]] = {
    "overview:read": {
        "label": "Ver panel general",
        "category": "Operaciones",
        "description": "Consultar KPIs ejecutivos, graficos y salud de equipos.",
    },
    "inventory:read": {
        "label": "Ver inventario",
        "category": "Inventario",
        "description": "Listar, buscar e inspeccionar equipos registrados.",
    },
    "inventory:write": {
        "label": "Editar inventario",
        "category": "Inventario",
        "description": "Agregar o eliminar equipos en inventory.yaml.",
    },
    "deploy:execute": {
        "label": "Desplegar VLANs",
        "category": "Cambios de red",
        "description": "Editar el Intent declarativo y ejecutar despliegues de VLANs.",
    },
    "ports:configure": {
        "label": "Configurar puertos",
        "category": "Cambios de red",
        "description": "Configurar puertos Access/Trunk, descripcion y estado administrativo.",
    },
    "backup:read": {
        "label": "Ver backups y diffs",
        "category": "Respaldos",
        "description": "Explorar historial de snapshots, comparar diffs y descargar .cfg.",
    },
    "backup:execute": {
        "label": "Ejecutar backups",
        "category": "Respaldos",
        "description": "Lanzar backups concurrentes contra equipos del inventario.",
    },
    "rollback:execute": {
        "label": "Ejecutar rollback",
        "category": "Cambios de red",
        "description": "Restaurar VLANs desde un snapshot historico.",
    },
    "audit:execute": {
        "label": "Ejecutar auditorias",
        "category": "Operaciones",
        "description": "Ejecutar auditorias de solo lectura y exportar resultados CSV.",
    },
    "mac:search": {
        "label": "Buscador global MAC/Puerto",
        "category": "Operaciones",
        "description": "Buscar direcciones MAC en paralelo en todos los switches para localizar puertos.",
    },
    "compliance:read": {
        "label": "Cumplimiento y Excel",
        "category": "Operaciones",
        "description": "Ejecutar auditorias de hardening (%) y descargar reportes ejecutivos Excel.",
    },
    "restconf:read": {
        "label": "RESTCONF lectura (GET)",
        "category": "Laboratorio",
        "description": "Enviar peticiones GET en el laboratorio RESTCONF.",
    },
    "restconf:write": {
        "label": "RESTCONF escritura",
        "category": "Laboratorio",
        "description": "Enviar peticiones PATCH, POST, PUT y DELETE en RESTCONF.",
    },
    "logs:read": {
        "label": "Ver logs de auditoria",
        "category": "Gobernanza",
        "description": "Consultar, filtrar y exportar el historial en SQLite.",
    },
    "automation:manage": {
        "label": "Programacion, Drift y Telegram",
        "category": "Gobernanza",
        "description": "Configurar backups programados, alertas de drift y bot de Telegram.",
    },
    "users:manage": {
        "label": "Administrar usuarios",
        "category": "Gobernanza",
        "description": "Crear, editar, desactivar, desbloquear y asignar permisos a usuarios.",
    },
}

ALL_PERMISSIONS: tuple[str, ...] = tuple(PERMISSIONS_CATALOG.keys())

ROLE_PRESET_PERMISSIONS: dict[str, tuple[str, ...]] = {
    "viewer": (
        "overview:read",
        "inventory:read",
        "backup:read",
        "audit:execute",
        "mac:search",
        "compliance:read",
        "restconf:read",
        "logs:read",
    ),
    "operator": (
        "overview:read",
        "inventory:read",
        "deploy:execute",
        "ports:configure",
        "backup:read",
        "backup:execute",
        "rollback:execute",
        "audit:execute",
        "mac:search",
        "compliance:read",
        "restconf:read",
        "logs:read",
    ),
    "admin": ALL_PERMISSIONS,
}

VALID_ROLES = ("viewer", "operator", "admin", "custom")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso(dt: datetime | None = None) -> str:
    return (dt or _utc_now()).isoformat(timespec="seconds")


def _parse_iso(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


@contextmanager
def _connect(db_path: Path | None = None) -> Iterator[sqlite3.Connection]:
    resolved = db_path or USERS_DB_FILE
    resolved.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(resolved), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_users_db(db_path: Path | None = None) -> None:
    """Crea el esquema SQLite de usuarios y sesiones si no existe."""
    resolved = db_path or USERS_DB_FILE
    if resolved in _INITIALIZED_USER_DBS and resolved.exists():
        return
    with _USERS_LOCK:
        if resolved in _INITIALIZED_USER_DBS and resolved.exists():
            return
        with _connect(resolved) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    full_name TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'viewer',
                    permissions_json TEXT NOT NULL DEFAULT '[]',
                    is_active INTEGER NOT NULL DEFAULT 1,
                    must_change_password INTEGER NOT NULL DEFAULT 0,
                    failed_attempts INTEGER NOT NULL DEFAULT 0,
                    locked_until TEXT DEFAULT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    last_login_at TEXT DEFAULT NULL,
                    created_by TEXT NOT NULL DEFAULT 'system'
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS user_sessions (
                    token_hash TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_sessions_user ON user_sessions(user_id, revoked)"
            )
        _INITIALIZED_USER_DBS.add(resolved)


def validate_username(username: str) -> str:
    clean = username.strip().lower()
    if not re.match(r"^[a-z0-9._-]{3,32}$", clean):
        raise ValueError(
            "El usuario debe tener entre 3 y 32 caracteres (solo letras minusculas, numeros, '.', '_' o '-')."
        )
    return clean


def validate_email(email: str) -> str:
    clean = email.strip().lower()
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", clean) or len(clean) > 120:
        raise ValueError("Ingresa un correo electronico valido.")
    return clean


def validate_password_strength(password: str) -> list[str]:
    """Devuelve lista de requisitos incumplidos (lista vacia si la contrasena es fuerte)."""
    errors: list[str] = []
    if len(password) < 10:
        errors.append("Mínimo 10 caracteres.")
    if not re.search(r"[A-Z]", password):
        errors.append("Al menos una letra mayúscula (A-Z).")
    if not re.search(r"[a-z]", password):
        errors.append("Al menos una letra minúscula (a-z).")
    if not re.search(r"\d", password):
        errors.append("Al menos un dígito (0-9).")
    if not re.search(r"[^A-Za-z0-9]", password):
        errors.append("Al menos un carácter especial (!@#$%^&*...).")
    return errors


def generate_strong_password(length: int = 16) -> str:
    """Genera una contrasena aleatoria criptograficamente segura que cumple toda la politica."""
    length = max(12, length)
    symbols = "!@#$%&*-_=+"
    required = [
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.digits),
        secrets.choice(symbols),
    ]
    alphabet = string.ascii_letters + string.digits + symbols
    rest = [secrets.choice(alphabet) for _ in range(length - len(required))]
    chars = required + rest
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def hash_password(password: str) -> str:
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=BCRYPT_ROUNDS))
    return hashed.decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except Exception:
        return False


def normalize_permissions(role: str, permissions: list[str] | tuple[str, ...] | set[str] | None) -> list[str]:
    if permissions is None:
        base = ROLE_PRESET_PERMISSIONS.get(role, ROLE_PRESET_PERMISSIONS["viewer"])
        return [p for p in ALL_PERMISSIONS if p in base]
    valid_set = {p for p in permissions if p in PERMISSIONS_CATALOG}
    # Garantiza visibilidad basica del panel si tiene al menos 1 permiso
    if valid_set:
        valid_set.add("overview:read")
    return [p for p in ALL_PERMISSIONS if p in valid_set]


def _row_to_user(row: sqlite3.Row) -> dict[str, Any]:
    try:
        perms = json.loads(row["permissions_json"]) if row["permissions_json"] else []
    except json.JSONDecodeError:
        perms = []
    locked_dt = _parse_iso(row["locked_until"])
    is_locked = bool(locked_dt and locked_dt > _utc_now())
    role_str = str(row["role"])
    effective_perms = (
        list(ALL_PERMISSIONS)
        if role_str == "admin"
        else [p for p in perms if p in PERMISSIONS_CATALOG]
    )
    return {
        "id": int(row["id"]),
        "username": str(row["username"]),
        "full_name": str(row["full_name"]),
        "email": str(row["email"]),
        "role": role_str,
        "permissions": effective_perms,
        "is_active": bool(row["is_active"]),
        "must_change_password": bool(row["must_change_password"]),
        "failed_attempts": int(row["failed_attempts"]),
        "locked_until": row["locked_until"],
        "is_locked": is_locked,
        "created_at": str(row["created_at"]),
        "updated_at": str(row["updated_at"]),
        "last_login_at": row["last_login_at"],
        "created_by": str(row["created_by"]),
    }


def has_any_users(db_path: Path | None = None) -> bool:
    init_users_db(db_path)
    with _connect(db_path) as conn:
        count = int(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0])
    return count > 0


def list_users(db_path: Path | None = None) -> list[dict[str, Any]]:
    init_users_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
    return [_row_to_user(r) for r in rows]


def get_user_by_id(user_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    init_users_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM users WHERE id = ?", (int(user_id),)).fetchone()
    return _row_to_user(row) if row else None


def count_active_sessions(db_path: Path | None = None) -> int:
    init_users_db(db_path)
    now_iso = _utc_iso()
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM user_sessions WHERE revoked = 0 AND expires_at > ?",
            (now_iso,),
        ).fetchone()
    return int(row[0] or 0)


def _count_other_active_admins(conn: sqlite3.Connection, exclude_user_id: int) -> int:
    rows = conn.execute(
        "SELECT id, role, permissions_json FROM users WHERE is_active = 1 AND id != ?",
        (int(exclude_user_id),),
    ).fetchall()
    count = 0
    for r in rows:
        try:
            perms = json.loads(r["permissions_json"]) if r["permissions_json"] else []
        except json.JSONDecodeError:
            perms = []
        if r["role"] == "admin" or "users:manage" in perms:
            count += 1
    return count


def create_user(
    *,
    username: str,
    full_name: str,
    email: str,
    password: str,
    role: str = "viewer",
    permissions: list[str] | None = None,
    must_change_password: bool = True,
    created_by: str = "system",
    db_path: Path | None = None,
    audit: bool = True,
) -> dict[str, Any]:
    """Crea un usuario con contrasena hasheada con bcrypt y permisos validados."""
    init_users_db(db_path)
    clean_user = validate_username(username)
    clean_email = validate_email(email)
    clean_name = full_name.strip()
    if len(clean_name) < 2 or len(clean_name) > 80:
        raise ValueError("El nombre completo debe tener entre 2 y 80 caracteres.")
    if role not in VALID_ROLES:
        raise ValueError(f"Rol invalido: {role}. Permitidos: {', '.join(VALID_ROLES)}")

    pw_errors = validate_password_strength(password)
    if pw_errors:
        raise ValueError("Contrasena debil: " + " ".join(pw_errors))

    norm_perms = normalize_permissions(role, permissions)
    if not norm_perms:
        raise ValueError("Debes asignar al menos un permiso al usuario.")

    pw_hash = hash_password(password)
    now = _utc_iso()

    with _USERS_LOCK:
        try:
            with _connect(db_path) as conn:
                cur = conn.execute(
                    """
                    INSERT INTO users (
                        username, full_name, email, password_hash, role, permissions_json,
                        is_active, must_change_password, failed_attempts, locked_until,
                        created_at, updated_at, created_by
                    ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, 0, NULL, ?, ?, ?)
                    """,
                    (
                        clean_user,
                        clean_name,
                        clean_email,
                        pw_hash,
                        role,
                        json.dumps(norm_perms),
                        1 if must_change_password else 0,
                        now,
                        now,
                        created_by,
                    ),
                )
                row = conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
        except sqlite3.IntegrityError as exc:
            raise ValueError(
                f"Ya existe un usuario con el nombre '{clean_user}' o correo '{clean_email}'."
            ) from exc

    user = _row_to_user(row)
    if audit:
        log_event(
            action="user_created",
            device="iam",
            device_type="security",
            protocol="Local IAM (SQLite + bcrypt)",
            status="OK",
            message=f"Usuario '{clean_user}' creado con rol '{role}' ({len(norm_perms)} permisos)",
            actor=created_by,
            simulate=False,
            details={"target_user": clean_user, "role": role, "permissions": norm_perms},
        )
    return user


def authenticate_user(
    identifier: str,
    password: str,
    *,
    db_path: Path | None = None,
    session_hours: int = DEFAULT_SESSION_HOURS,
    audit: bool = True,
) -> tuple[bool, str, dict[str, Any] | None, str]:
    """Autentica por username o email, aplica lockout por fuerza bruta y emite token de sesion."""
    init_users_db(db_path)
    clean_id = identifier.strip().lower()
    if not clean_id or not password:
        return False, "Ingresa tu usuario/correo y contraseña.", None, ""

    now = _utc_now()
    now_iso = _utc_iso(now)

    with _USERS_LOCK:
        with _connect(db_path) as conn:
            row = conn.execute(
                "SELECT * FROM users WHERE username = ? OR email = ?",
                (clean_id, clean_id),
            ).fetchone()

            if row is None:
                # Ejecutar verificacion dummy para reducir diferencias de tiempo
                bcrypt.checkpw(b"dummy-timing-guard", bcrypt.gensalt(rounds=4))
                if audit:
                    log_event(
                        action="auth_login_failed",
                        device="iam",
                        device_type="security",
                        protocol="Local IAM",
                        status="ERROR",
                        message=f"Intento fallido para identificador inexistente '{clean_id}'",
                        actor=clean_id,
                        simulate=False,
                    )
                return False, "Credenciales inválidas.", None, ""

            username = str(row["username"])
            if not bool(row["is_active"]):
                if audit:
                    log_event(
                        action="auth_login_failed",
                        device="iam",
                        device_type="security",
                        protocol="Local IAM",
                        status="ERROR",
                        message=f"Intento de acceso en cuenta desactivada '{username}'",
                        actor=username,
                        simulate=False,
                    )
                return False, "Esta cuenta está desactivada. Contacta a un administrador.", None, ""

            locked_until_dt = _parse_iso(row["locked_until"])
            if locked_until_dt and locked_until_dt > now:
                remaining_min = max(1, int((locked_until_dt - now).total_seconds() // 60) + 1)
                return (
                    False,
                    f"Cuenta bloqueada temporalmente por intentos fallidos. Reintenta en ~{remaining_min} min o solicita desbloqueo.",
                    None,
                    "",
                )

            if not verify_password(password, str(row["password_hash"])):
                new_attempts = int(row["failed_attempts"]) + 1
                lock_iso: str | None = None
                if new_attempts >= MAX_FAILED_ATTEMPTS:
                    lock_iso = _utc_iso(now + timedelta(minutes=LOCKOUT_MINUTES))
                conn.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ?, updated_at = ? WHERE id = ?",
                    (new_attempts, lock_iso, now_iso, row["id"]),
                )
                if audit:
                    log_event(
                        action="auth_lockout" if lock_iso else "auth_login_failed",
                        device="iam",
                        device_type="security",
                        protocol="Local IAM",
                        status="ERROR",
                        message=(
                            f"Cuenta '{username}' bloqueada {LOCKOUT_MINUTES} min tras {new_attempts} fallos"
                            if lock_iso
                            else f"Contraseña incorrecta para '{username}' (intento {new_attempts}/{MAX_FAILED_ATTEMPTS})"
                        ),
                        actor=username,
                        simulate=False,
                    )
                if lock_iso:
                    return (
                        False,
                        f"Cuenta bloqueada durante {LOCKOUT_MINUTES} minutos tras {MAX_FAILED_ATTEMPTS} intentos fallidos.",
                        None,
                        "",
                    )
                remaining = MAX_FAILED_ATTEMPTS - new_attempts
                return (
                    False,
                    f"Credenciales inválidas. Te quedan {remaining} intento(s) antes del bloqueo temporal.",
                    None,
                    "",
                )

            # Login exitoso: resetea contador, registra last_login_at y crea sesion revocable
            raw_token = secrets.token_urlsafe(32)
            token_hash = _hash_token(raw_token)
            expires_iso = _utc_iso(now + timedelta(hours=max(1, session_hours)))
            conn.execute(
                """
                UPDATE users
                SET failed_attempts = 0, locked_until = NULL, last_login_at = ?, updated_at = ?
                WHERE id = ?
                """,
                (now_iso, now_iso, row["id"]),
            )
            conn.execute(
                """
                INSERT INTO user_sessions (token_hash, user_id, created_at, expires_at, revoked)
                VALUES (?, ?, ?, ?, 0)
                """,
                (token_hash, row["id"], now_iso, expires_iso),
            )
            updated_row = conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()

    user = _row_to_user(updated_row)
    if audit:
        log_event(
            action="auth_login_ok",
            device="iam",
            device_type="security",
            protocol="Local IAM",
            status="OK",
            message=f"Inicio de sesion exitoso ({user['role']})",
            actor=user["username"],
            simulate=False,
            details={"email": user["email"], "role": user["role"]},
        )
    return True, "Sesión iniciada correctamente.", user, raw_token


def validate_session_token(raw_token: str, db_path: Path | None = None) -> dict[str, Any] | None:
    """Valida que el token exista en SQLite, no este revocado, no haya expirado y el usuario siga activo."""
    if not raw_token:
        return None
    init_users_db(db_path)
    token_hash = _hash_token(raw_token)
    now_iso = _utc_iso()
    with _connect(db_path) as conn:
        row = conn.execute(
            """
            SELECT u.*
            FROM user_sessions s
            INNER JOIN users u ON u.id = s.user_id
            WHERE s.token_hash = ? AND s.revoked = 0 AND s.expires_at > ? AND u.is_active = 1
            """,
            (token_hash, now_iso),
        ).fetchone()
    return _row_to_user(row) if row else None


def revoke_session_token(raw_token: str, *, actor: str = "", db_path: Path | None = None, audit: bool = True) -> None:
    if not raw_token:
        return
    init_users_db(db_path)
    token_hash = _hash_token(raw_token)
    with _USERS_LOCK:
        with _connect(db_path) as conn:
            conn.execute(
                "UPDATE user_sessions SET revoked = 1 WHERE token_hash = ?",
                (token_hash,),
            )
    if audit and actor:
        log_event(
            action="auth_logout",
            device="iam",
            device_type="security",
            protocol="Local IAM",
            status="OK",
            message="Cierre de sesion manual",
            actor=actor,
            simulate=False,
        )


def revoke_all_user_sessions(
    user_id: int,
    *,
    actor: str = "admin",
    db_path: Path | None = None,
    audit: bool = True,
) -> int:
    init_users_db(db_path)
    with _USERS_LOCK:
        with _connect(db_path) as conn:
            cur = conn.execute(
                "UPDATE user_sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0",
                (int(user_id),),
            )
            revoked_count = cur.rowcount
            user_row = conn.execute("SELECT username FROM users WHERE id = ?", (int(user_id),)).fetchone()
    if audit and user_row:
        log_event(
            action="user_sessions_revoked",
            device="iam",
            device_type="security",
            protocol="Local IAM",
            status="OK",
            message=f"Se revocaron {revoked_count} sesion(es) de '{user_row['username']}'",
            actor=actor,
            simulate=False,
        )
    return revoked_count


def update_user(
    user_id: int,
    *,
    full_name: str,
    email: str,
    role: str,
    permissions: list[str],
    is_active: bool,
    actor: str = "admin",
    db_path: Path | None = None,
    audit: bool = True,
) -> dict[str, Any]:
    """Actualiza perfil, rol, permisos granulares y estado activo protegiendo al ultimo admin."""
    init_users_db(db_path)
    clean_email = validate_email(email)
    clean_name = full_name.strip()
    if len(clean_name) < 2 or len(clean_name) > 80:
        raise ValueError("El nombre completo debe tener entre 2 y 80 caracteres.")
    if role not in VALID_ROLES:
        raise ValueError(f"Rol invalido: {role}")

    norm_perms = normalize_permissions(role, permissions)
    if not norm_perms:
        raise ValueError("El usuario debe tener al menos un permiso asignado.")

    keeps_admin_power = is_active and (role == "admin" or "users:manage" in norm_perms)
    now_iso = _utc_iso()

    with _USERS_LOCK:
        try:
            with _connect(db_path) as conn:
                existing = conn.execute("SELECT * FROM users WHERE id = ?", (int(user_id),)).fetchone()
                if existing is None:
                    raise ValueError("Usuario no encontrado.")

                if not keeps_admin_power and _count_other_active_admins(conn, int(user_id)) == 0:
                    raise ValueError(
                        "Operacion bloqueada: debe existir al menos un Administrador activo con permiso 'users:manage'."
                    )

                conn.execute(
                    """
                    UPDATE users
                    SET full_name = ?, email = ?, role = ?, permissions_json = ?,
                        is_active = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        clean_name,
                        clean_email,
                        role,
                        json.dumps(norm_perms),
                        1 if is_active else 0,
                        now_iso,
                        int(user_id),
                    ),
                )
                if not is_active:
                    conn.execute(
                        "UPDATE user_sessions SET revoked = 1 WHERE user_id = ?",
                        (int(user_id),),
                    )
                row = conn.execute("SELECT * FROM users WHERE id = ?", (int(user_id),)).fetchone()
        except sqlite3.IntegrityError as exc:
            raise ValueError(f"El correo '{clean_email}' ya esta registrado en otro usuario.") from exc

    updated = _row_to_user(row)
    if audit:
        log_event(
            action="user_updated",
            device="iam",
            device_type="security",
            protocol="Local IAM",
            status="OK",
            message=(
                f"Usuario '{updated['username']}' actualizado: rol={role}, activo={is_active}, "
                f"permisos={len(norm_perms)}"
            ),
            actor=actor,
            simulate=False,
            details={"target_user": updated["username"], "role": role, "permissions": norm_perms},
        )
    return updated


def change_own_password(
    user_id: int,
    current_password: str,
    new_password: str,
    *,
    db_path: Path | None = None,
    audit: bool = True,
) -> dict[str, Any]:
    """Permite al usuario cambiar su propia contrasena verificando la actual."""
    init_users_db(db_path)
    pw_errors = validate_password_strength(new_password)
    if pw_errors:
        raise ValueError("Nueva contrasena debil: " + " ".join(pw_errors))
    if current_password == new_password:
        raise ValueError("La nueva contraseña debe ser diferente a la contraseña actual.")

    now_iso = _utc_iso()
    with _USERS_LOCK:
        with _connect(db_path) as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (int(user_id),)).fetchone()
            if row is None:
                raise ValueError("Usuario no encontrado.")
            if not verify_password(current_password, str(row["password_hash"])):
                raise ValueError("La contraseña actual no es correcta.")
            new_hash = hash_password(new_password)
            conn.execute(
                """
                UPDATE users
                SET password_hash = ?, must_change_password = 0, updated_at = ?
                WHERE id = ?
                """,
                (new_hash, now_iso, int(user_id)),
            )
            updated_row = conn.execute("SELECT * FROM users WHERE id = ?", (int(user_id),)).fetchone()

    user = _row_to_user(updated_row)
    if audit:
        log_event(
            action="auth_password_changed",
            device="iam",
            device_type="security",
            protocol="Local IAM",
            status="OK",
            message="Contraseña actualizada por el propio usuario",
            actor=user["username"],
            simulate=False,
        )
    return user


def admin_reset_password(
    user_id: int,
    new_password: str,
    *,
    require_change: bool = True,
    actor: str = "admin",
    db_path: Path | None = None,
    audit: bool = True,
) -> dict[str, Any]:
    """Restablece la contrasena de un usuario, desbloquea cuenta y revoca sus sesiones previas."""
    init_users_db(db_path)
    pw_errors = validate_password_strength(new_password)
    if pw_errors:
        raise ValueError("Contrasena debil: " + " ".join(pw_errors))

    new_hash = hash_password(new_password)
    now_iso = _utc_iso()

    with _USERS_LOCK:
        with _connect(db_path) as conn:
            existing = conn.execute("SELECT * FROM users WHERE id = ?", (int(user_id),)).fetchone()
            if existing is None:
                raise ValueError("Usuario no encontrado.")
            conn.execute(
                """
                UPDATE users
                SET password_hash = ?, must_change_password = ?, failed_attempts = 0,
                    locked_until = NULL, updated_at = ?
                WHERE id = ?
                """,
                (new_hash, 1 if require_change else 0, now_iso, int(user_id)),
            )
            conn.execute(
                "UPDATE user_sessions SET revoked = 1 WHERE user_id = ?",
                (int(user_id),),
            )
            row = conn.execute("SELECT * FROM users WHERE id = ?", (int(user_id),)).fetchone()

    user = _row_to_user(row)
    if audit:
        log_event(
            action="user_password_reset",
            device="iam",
            device_type="security",
            protocol="Local IAM",
            status="OK",
            message=f"Contraseña restablecida para '{user['username']}' y sesiones revocadas",
            actor=actor,
            simulate=False,
        )
    return user


def unlock_user(
    user_id: int,
    *,
    actor: str = "admin",
    db_path: Path | None = None,
    audit: bool = True,
) -> dict[str, Any]:
    """Desbloquea una cuenta bloqueada por intentos fallidos."""
    init_users_db(db_path)
    now_iso = _utc_iso()
    with _USERS_LOCK:
        with _connect(db_path) as conn:
            existing = conn.execute("SELECT * FROM users WHERE id = ?", (int(user_id),)).fetchone()
            if existing is None:
                raise ValueError("Usuario no encontrado.")
            conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL, updated_at = ? WHERE id = ?",
                (now_iso, int(user_id)),
            )
            row = conn.execute("SELECT * FROM users WHERE id = ?", (int(user_id),)).fetchone()

    user = _row_to_user(row)
    if audit:
        log_event(
            action="user_unlocked",
            device="iam",
            device_type="security",
            protocol="Local IAM",
            status="OK",
            message=f"Cuenta '{user['username']}' desbloqueada",
            actor=actor,
            simulate=False,
        )
    return user


def delete_user(
    user_id: int,
    *,
    actor_user_id: int | None = None,
    actor: str = "admin",
    db_path: Path | None = None,
    audit: bool = True,
) -> str:
    """Elimina un usuario protegiendo auto-eliminacion y al ultimo administrador activo."""
    init_users_db(db_path)
    if actor_user_id is not None and int(actor_user_id) == int(user_id):
        raise ValueError("No puedes eliminar tu propia cuenta mientras tienes sesión activa.")

    with _USERS_LOCK:
        with _connect(db_path) as conn:
            existing = conn.execute("SELECT * FROM users WHERE id = ?", (int(user_id),)).fetchone()
            if existing is None:
                raise ValueError("Usuario no encontrado.")
            if _count_other_active_admins(conn, int(user_id)) == 0:
                raise ValueError(
                    "Operacion bloqueada: no se puede eliminar al ultimo Administrador activo."
                )
            username = str(existing["username"])
            conn.execute("DELETE FROM users WHERE id = ?", (int(user_id),))

    if audit:
        log_event(
            action="user_deleted",
            device="iam",
            device_type="security",
            protocol="Local IAM",
            status="OK",
            message=f"Usuario '{username}' eliminado",
            actor=actor,
            simulate=False,
        )
    return username
