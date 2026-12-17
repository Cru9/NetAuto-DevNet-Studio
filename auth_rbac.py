"""Autenticacion dual (OIDC nativo de Streamlit + IAM local SQLite/bcrypt) y permisos granulares."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Literal

import streamlit as st

from seed_demo import DEMO_ACCOUNTS, ensure_demo_environment, is_demo_mode
from user_store import (
    ALL_PERMISSIONS,
    PERMISSIONS_CATALOG,
    ROLE_PRESET_PERMISSIONS,
    authenticate_user,
    change_own_password,
    create_user,
    has_any_users,
    revoke_session_token,
    validate_password_strength,
    validate_session_token,
)

RoleName = Literal["viewer", "operator", "admin", "custom"]
AuthSource = Literal["oidc", "local_db", "local_dev"]

ROLE_LEVELS: dict[str, int] = {
    "viewer": 1,
    "custom": 1,
    "operator": 2,
    "admin": 3,
}

ROLE_LABELS: dict[str, str] = {
    "viewer": "Lectura (Viewer)",
    "operator": "Operador",
    "admin": "Administrador",
    "custom": "Personalizado",
}

ROLE_COLORS: dict[str, str] = {
    "viewer": "gray",
    "operator": "blue",
    "admin": "violet",
    "custom": "orange",
}


@dataclass(frozen=True)
class AuthContext:
    """Identidad verificada, rol y conjunto exacto de permisos de la sesion actual."""

    authenticated: bool
    auth_source: AuthSource
    user_id: int | None
    username: str
    email: str
    display_name: str
    role: RoleName
    permissions: frozenset[str]
    must_change_password: bool = False

    @property
    def oidc_enabled(self) -> bool:
        return self.auth_source == "oidc"

    @property
    def is_local_db(self) -> bool:
        return self.auth_source == "local_db"

    @property
    def actor_id(self) -> str:
        if self.auth_source == "oidc" and self.email:
            return self.email
        if self.username:
            return self.username
        return self.display_name or "operador"

    def has_role(self, minimum_role: str) -> bool:
        return ROLE_LEVELS.get(self.role, 0) >= ROLE_LEVELS.get(minimum_role, 99)

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions


def _safe_secrets_section(section: str) -> dict[str, Any]:
    """Lee una seccion de st.secrets sin lanzar error si no existe secrets.toml."""
    try:
        if section in st.secrets:
            return dict(st.secrets[section])
    except Exception:
        return {}
    return {}


def is_oidc_required() -> bool:
    """Devuelve True si NETAUTO_REQUIRE_OIDC=true exige SSO OIDC exclusivamente."""
    return os.getenv("NETAUTO_REQUIRE_OIDC", "").strip().lower() in ("1", "true", "yes", "on")


def get_auth_mode() -> str:
    """Modos soportados via NETAUTO_AUTH_MODE: 'auto' (default), 'local', 'oidc', 'off'."""
    return os.getenv("NETAUTO_AUTH_MODE", "auto").strip().lower()


def get_oidc_providers() -> list[str]:
    """Detecta proveedores OIDC configurados en [auth] o [auth.<provider>] en secrets.toml."""
    auth_cfg = _safe_secrets_section("auth")
    if not auth_cfg:
        return []
    if auth_cfg.get("client_id") and auth_cfg.get("server_metadata_url"):
        return ["default"]
    providers: list[str] = []
    for key, val in auth_cfg.items():
        if isinstance(val, dict) or hasattr(val, "keys"):
            sub = dict(val)
            if sub.get("client_id") and sub.get("server_metadata_url"):
                providers.append(str(key))
    return providers


def is_oidc_configured() -> bool:
    return bool(get_oidc_providers())


def resolve_role_for_email(email: str, rbac_cfg: dict[str, Any] | None = None) -> RoleName:
    """Resuelve el rol RBAC (admin > operator > viewer) a partir de [rbac] en secrets.toml."""
    cfg = rbac_cfg if rbac_cfg is not None else _safe_secrets_section("rbac")
    clean_email = email.strip().lower()

    admins = {str(x).strip().lower() for x in cfg.get("admins", []) if str(x).strip()}
    operators = {str(x).strip().lower() for x in cfg.get("operators", []) if str(x).strip()}
    viewers = {str(x).strip().lower() for x in cfg.get("viewers", []) if str(x).strip()}

    if clean_email and clean_email in admins:
        return "admin"
    if clean_email and clean_email in operators:
        return "operator"
    if clean_email and clean_email in viewers:
        return "viewer"

    default_role = str(cfg.get("default_role", "viewer")).strip().lower()
    if default_role in ("viewer", "operator", "admin"):
        return default_role  # type: ignore[return-value]
    return "viewer"


def _read_st_user() -> tuple[bool, str, str]:
    try:
        logged_in = bool(getattr(st.user, "is_logged_in", False))
        email = str(getattr(st.user, "email", "") or "").strip()
        name = str(getattr(st.user, "name", "") or email or "usuario").strip()
        return logged_in, email, name
    except Exception:
        return False, "", ""


def _render_first_admin_setup() -> None:
    """Asistente seguro de primer arranque: crea al primer Administrador sin passwords hardcodeados."""
    _, center, _ = st.columns([1, 2, 1])
    with center:
        st.title("Configuración inicial de acceso", icon=":material/admin_panel_settings:")
        st.caption(
            "No existen usuarios registrados aún. Crea la cuenta del primer **Administrador** "
            "para habilitar el sistema de acceso seguro (SQLite + bcrypt)."
        )
        with st.container(border=True):
            st.markdown("**Política de contraseña:** mínimo 10 caracteres, mayúscula, minúscula, dígito y símbolo.")
            with st.form("bootstrap_admin_form"):
                username = st.text_input(
                    "Usuario administrador",
                    placeholder="ej. admin.red",
                    max_chars=32,
                    key="boot_username",
                )
                full_name = st.text_input(
                    "Nombre completo",
                    placeholder="ej. Ingeniero de Red",
                    max_chars=80,
                    key="boot_fullname",
                )
                email = st.text_input(
                    "Correo electrónico",
                    placeholder="admin@tu-empresa.com",
                    max_chars=120,
                    key="boot_email",
                )
                password = st.text_input(
                    "Contraseña",
                    type="password",
                    key="boot_password",
                )
                confirm = st.text_input(
                    "Confirmar contraseña",
                    type="password",
                    key="boot_confirm",
                )
                submitted = st.form_submit_button(
                    "Crear Administrador e iniciar sesión",
                    type="primary",
                    icon=":material/verified_user:",
                    width="stretch",
                )

            if submitted:
                if password != confirm:
                    st.error("Las contraseñas no coinciden.", icon=":material/error:")
                else:
                    try:
                        created = create_user(
                            username=username,
                            full_name=full_name,
                            email=email,
                            password=password,
                            role="admin",
                            permissions=list(ALL_PERMISSIONS),
                            must_change_password=False,
                            created_by="bootstrap",
                        )
                        ok, msg, _, token = authenticate_user(created["username"], password)
                        if ok and token:
                            st.session_state["local_session_token"] = token
                            st.toast(
                                f"Administrador '{created['username']}' creado correctamente.",
                                icon=":material/check_circle:",
                            )
                            st.rerun()
                        else:
                            st.error(msg, icon=":material/error:")
                    except ValueError as err:
                        st.error(str(err), title="Datos inválidos", icon=":material/error:")
    st.stop()


def _render_local_login_screen(oidc_providers: list[str]) -> None:
    """Pantalla profesional de inicio de sesion (local SQLite/bcrypt y OIDC opcional)."""
    _, center, _ = st.columns([1, 1.6, 1])
    with center:
        st.title("NetAuto DevNet Studio", icon=":material/hub:")
        st.caption("Plataforma de automatización de red multivendor · Acceso protegido")

        with st.container(border=True):
            st.subheader("Iniciar sesión", icon=":material/login:")
            if is_demo_mode():
                demo_lines = "\n".join(
                    f"- **{acc['role'].upper()}**: usuario `{acc['username']}` · contraseña `{acc['password']}`"
                    for acc in DEMO_ACCOUNTS
                )
                st.info(
                    f"Entorno **Demo / Laboratorio GitHub** activo (`NETAUTO_DEMO_MODE=true`). "
                    f"Usa cualquiera de estas cuentas para explorar todos los módulos y roles RBAC:\n{demo_lines}",
                    title="Credenciales de demostración",
                    icon=":material/info:",
                )
            with st.form("local_login_form"):
                identifier = st.text_input(
                    "Usuario o correo electrónico",
                    placeholder="ej. admin.red",
                    key="login_identifier",
                )
                password = st.text_input(
                    "Contraseña",
                    type="password",
                    key="login_password",
                )
                submitted = st.form_submit_button(
                    "Entrar",
                    type="primary",
                    icon=":material/login:",
                    width="stretch",
                )

            if submitted:
                ok, msg, user, token = authenticate_user(identifier, password)
                if ok and user and token:
                    st.session_state["local_session_token"] = token
                    st.rerun()
                else:
                    st.error(msg, title="Acceso denegado", icon=":material/lock:")

            if oidc_providers:
                st.caption("O inicia sesión con tu proveedor corporativo SSO:")
                if oidc_providers == ["default"]:
                    if st.button(
                        "Continuar con SSO (OIDC)",
                        icon=":material/key:",
                        width="stretch",
                        key="oidc_login_default",
                    ):
                        st.login()
                else:
                    with st.container(horizontal=True):
                        for provider in oidc_providers:
                            if st.button(
                                f"SSO {provider.capitalize()}",
                                icon=":material/key:",
                                key=f"oidc_login_{provider}",
                            ):
                                st.login(provider)
    st.stop()


def _render_mandatory_password_change(user: dict[str, Any]) -> None:
    """Obliga a rotar la contrasena inicial antes de acceder a herramientas de red."""
    _, center, _ = st.columns([1, 1.8, 1])
    with center:
        st.title("Cambio de contraseña obligatorio", icon=":material/lock_reset:")
        st.warning(
            f"Hola **{user['full_name']}**, tu cuenta requiere establecer una contraseña personal "
            "antes de continuar.",
            title="Primer inicio o contraseña restablecida",
            icon=":material/warning:",
        )
        with st.container(border=True):
            st.caption("Requisitos: mínimo 10 caracteres, mayúscula, minúscula, dígito y símbolo.")
            with st.form("force_pw_change_form"):
                current_pw = st.text_input("Contraseña actual", type="password", key="force_curr_pw")
                new_pw = st.text_input("Nueva contraseña", type="password", key="force_new_pw")
                confirm_pw = st.text_input(
                    "Confirmar nueva contraseña", type="password", key="force_confirm_pw"
                )
                submitted = st.form_submit_button(
                    "Guardar nueva contraseña",
                    type="primary",
                    icon=":material/save:",
                    width="stretch",
                )
            if submitted:
                if new_pw != confirm_pw:
                    st.error("La confirmación no coincide con la nueva contraseña.", icon=":material/error:")
                else:
                    pw_errs = validate_password_strength(new_pw)
                    if pw_errs:
                        st.error(" ".join(pw_errs), title="Contraseña débil", icon=":material/error:")
                    else:
                        try:
                            change_own_password(user["id"], current_pw, new_pw)
                            st.toast("Contraseña actualizada correctamente.", icon=":material/check_circle:")
                            st.rerun()
                        except ValueError as err:
                            st.error(str(err), icon=":material/error:")

            if st.button("Cerrar sesión", icon=":material/logout:", width="stretch", key="force_pw_logout"):
                token = str(st.session_state.pop("local_session_token", ""))
                revoke_session_token(token, actor=user["username"])
                st.rerun()
    st.stop()


def enforce_authentication() -> AuthContext:
    """Evalua OIDC y/o IAM local SQLite+bcrypt y detiene la ejecucion si el usuario no esta autenticado."""
    auth_mode = get_auth_mode()
    providers = get_oidc_providers()
    oidc_configured = bool(providers)
    logged_in_oidc, oidc_email, oidc_name = _read_st_user()

    # 1. Usuario autenticado via OIDC (real o inyectado por AppTest)
    if logged_in_oidc and oidc_email:
        role = resolve_role_for_email(oidc_email)
        perms = frozenset(ROLE_PRESET_PERMISSIONS.get(role, ROLE_PRESET_PERMISSIONS["viewer"]))
        return AuthContext(
            authenticated=True,
            auth_source="oidc",
            user_id=None,
            username=oidc_email,
            email=oidc_email,
            display_name=oidc_name,
            role=role,
            permissions=perms,
        )

    # 2. Politica estricta OIDC exclusivamente
    if (is_oidc_required() or auth_mode == "oidc") and not oidc_configured:
        st.title("Autenticación OIDC obligatoria no configurada", icon=":material/lock:")
        st.error(
            "Se requiere autenticación OIDC (`NETAUTO_REQUIRE_OIDC=true` o `NETAUTO_AUTH_MODE=oidc`), "
            "pero falta la sección `[auth]` en `.streamlit/secrets.toml`.",
            title="Acceso bloqueado por política de seguridad",
            icon=":material/shield:",
        )
        st.stop()

    # 3. Modo OIDC exclusivo configurado -> mostrar pantalla OIDC
    if auth_mode == "oidc" and oidc_configured:
        _render_local_login_screen(providers)

    # 4. Opt-out explicito SOLO para scripts automatizados sin login (NETAUTO_AUTH_MODE=off)
    if auth_mode == "off":
        local_role_raw = os.getenv("NETAUTO_LOCAL_ROLE", "admin").strip().lower()
        local_role: RoleName = (
            local_role_raw if local_role_raw in ("viewer", "operator", "admin") else "admin"  # type: ignore[assignment]
        )
        local_actor = str(st.session_state.get("operator_name", "operador")).strip() or "operador"
        return AuthContext(
            authenticated=True,
            auth_source="local_dev",
            user_id=None,
            username=local_actor,
            email="",
            display_name=local_actor,
            role=local_role,
            permissions=frozenset(ROLE_PRESET_PERMISSIONS[local_role]),
        )

    # 5. Autenticacion local SQLite + bcrypt (habilitada por defecto)
    if is_demo_mode():
        ensure_demo_environment()

    if not has_any_users():
        _render_first_admin_setup()

    token = str(st.session_state.get("local_session_token", ""))
    user = validate_session_token(token)
    if user is None:
        if token:
            st.session_state.pop("local_session_token", None)
        _render_local_login_screen(providers)

    assert user is not None
    if user["must_change_password"]:
        _render_mandatory_password_change(user)

    role_val: RoleName = (
        user["role"] if user["role"] in ("viewer", "operator", "admin", "custom") else "viewer"  # type: ignore[assignment]
    )
    return AuthContext(
        authenticated=True,
        auth_source="local_db",
        user_id=int(user["id"]),
        username=str(user["username"]),
        email=str(user["email"]),
        display_name=str(user["full_name"]),
        role=role_val,
        permissions=frozenset(user["permissions"]),
        must_change_password=False,
    )


def logout_current_session() -> None:
    """Cierra la sesion activa (OIDC o token local revocado en SQLite)."""
    ctx = get_auth_context()
    if ctx.auth_source == "oidc":
        st.logout()
        return
    token = str(st.session_state.pop("local_session_token", ""))
    revoke_session_token(token, actor=ctx.actor_id)
    st.session_state.pop("_auth_context", None)
    st.rerun()


def get_auth_context() -> AuthContext:
    ctx = st.session_state.get("_auth_context")
    if isinstance(ctx, AuthContext):
        return ctx
    return AuthContext(
        authenticated=False,
        auth_source="local_db",
        user_id=None,
        username="",
        email="",
        display_name="",
        role="viewer",
        permissions=frozenset(),
    )


def has_role(minimum_role: str) -> bool:
    return get_auth_context().has_role(minimum_role)


def has_permission(permission: str) -> bool:
    return get_auth_context().has_permission(permission)


def require_role(minimum_role: str, action_description: str = "acceder a esta sección") -> None:
    ctx = get_auth_context()
    if not ctx.has_role(minimum_role):
        st.error(
            f"Tu rol actual es **{ROLE_LABELS.get(ctx.role, ctx.role)}**. Se requiere "
            f"**{ROLE_LABELS.get(minimum_role, minimum_role)}** o superior para {action_description}.",
            title="Permisos insuficientes (RBAC)",
            icon=":material/lock:",
        )
        st.stop()


def require_permission(permission: str, action_description: str = "acceder a esta sección") -> None:
    ctx = get_auth_context()
    if not ctx.has_permission(permission):
        perm_label = PERMISSIONS_CATALOG.get(permission, {}).get("label", permission)
        st.error(
            f"Tu cuenta (**{ctx.actor_id}**) no tiene el permiso **{perm_label}** (`{permission}`) "
            f"necesario para {action_description}. Solicítalo a un Administrador.",
            title="Acceso restringido por permisos",
            icon=":material/lock:",
        )
        st.stop()
