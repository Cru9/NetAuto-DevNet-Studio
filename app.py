"""Punto de entrada multipagina de NetAuto DevNet Studio (Produccion con login y permisos granulares)."""

from __future__ import annotations

import os

import streamlit as st

from audit_logger import init_audit_db
from auth_rbac import (
    ROLE_COLORS,
    ROLE_LABELS,
    enforce_authentication,
    logout_current_session,
)
from net_utils import BASE_DIR
from scheduler_service import get_background_scheduler
from user_store import change_own_password, init_users_db, validate_password_strength

st.set_page_config(
    page_icon=":material/hub:",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Inicializar bases de datos SQLite (auditoria + usuarios), programador y estado global
init_audit_db()
init_users_db()
get_background_scheduler()

if "operator_name" not in st.session_state:
    st.session_state["operator_name"] = os.getenv("NETAUTO_ACTOR", "operador")
if "sess_user" not in st.session_state:
    st.session_state["sess_user"] = ""
if "sess_pass" not in st.session_state:
    st.session_state["sess_pass"] = ""

# 1. Autenticacion (OIDC o IAM local SQLite/bcrypt) + permisos granulares
auth_ctx = enforce_authentication()
st.session_state["_auth_context"] = auth_ctx


@st.dialog("Cambiar mi contraseña")
def show_change_own_password_dialog() -> None:
    st.caption("Mínimo 10 caracteres con mayúscula, minúscula, dígito y símbolo.")
    with st.form("self_pw_change_form"):
        curr_pw = st.text_input("Contraseña actual", type="password", key="self_curr_pw")
        new_pw = st.text_input("Nueva contraseña", type="password", key="self_new_pw")
        confirm_pw = st.text_input("Confirmar nueva contraseña", type="password", key="self_conf_pw")
        submitted = st.form_submit_button(
            "Actualizar contraseña",
            type="primary",
            icon=":material/save:",
            width="stretch",
        )
    if submitted:
        if new_pw != confirm_pw:
            st.error("La confirmación no coincide.", icon=":material/error:")
        else:
            errs = validate_password_strength(new_pw)
            if errs:
                st.error(" ".join(errs), title="Contraseña débil", icon=":material/error:")
            elif auth_ctx.user_id is not None:
                try:
                    change_own_password(auth_ctx.user_id, curr_pw, new_pw)
                    st.toast("Contraseña actualizada correctamente.", icon=":material/check_circle:")
                    st.rerun()
                except ValueError as exc:
                    st.error(str(exc), icon=":material/error:")


# 2. Definir navegacion multipagina condicionada por permisos granulares
ops_pages = [
    st.Page(
        "app_pages/overview.py",
        title="Panel general",
        icon=":material/dashboard:",
        url_path="overview",
        default=True,
        help=(
            "Resumen ejecutivo del inventario, estado de backups, tasa de exito "
            "de operaciones y salud reciente por equipo."
        ),
    ),
]

if auth_ctx.has_permission("inventory:read"):
    ops_pages.append(
        st.Page(
            "app_pages/inventory.py",
            title="Inventario de red",
            icon=":material/router:",
            url_path="inventory",
            help=(
                "Explora, filtra, agrega o elimina equipos en inventory.yaml con "
                "validacion Pydantic y configuracion TLS/SSH por equipo."
            ),
        )
    )

if auth_ctx.has_permission("deploy:execute"):
    ops_pages.append(
        st.Page(
            "app_pages/deploy_vlans.py",
            title="Despliegue de VLANs",
            icon=":material/rocket_launch:",
            url_path="deploy_vlans",
            help=(
                "Edita el Intent declarativo, previsualiza artefactos multivendor "
                "y ejecuta despliegues Canary con verificacion estricta y diff post-cambio."
            ),
        )
    )

if auth_ctx.has_permission("ports:configure"):
    ops_pages.append(
        st.Page(
            "app_pages/port_config.py",
            title="Configuración de puertos",
            icon=":material/settings_ethernet:",
            url_path="port_config",
            help=(
                "Configura puertos Access o Trunk, descripcion y estado Up/Down en "
                "Cisco SF300 y Huawei S5735 con proteccion de uplinks y backup previo."
            ),
        )
    )

if auth_ctx.has_permission("backup:read") or auth_ctx.has_permission("backup:execute"):
    ops_pages.append(
        st.Page(
            "app_pages/backups.py",
            title="Backups, diff y rollback",
            icon=":material/backup:",
            url_path="backups",
            help=(
                "Ejecuta backups concurrentes, compara versiones historicas con diff "
                "unificado y prepara rollbacks controlados de VLANs."
            ),
        )
    )

if auth_ctx.has_permission("audit:execute"):
    ops_pages.append(
        st.Page(
            "app_pages/audit.py",
            title="Auditoría de solo lectura",
            icon=":material/fact_check:",
            url_path="audit",
            help=(
                "Audita version, VLANs parseadas (TextFSM/regex) e interfaces en "
                "paralelo sin modificar configuracion y exporta a CSV."
            ),
        )
    )

if auth_ctx.has_permission("mac:search"):
    ops_pages.append(
        st.Page(
            "app_pages/mac_finder.py",
            title="Buscador MAC / Puerto",
            icon=":material/manage_search:",
            url_path="mac_finder",
            help=(
                "Localiza en paralelo en qué switch, VLAN y puerto físico está conectada "
                "una dirección MAC completa o parcial en toda tu red."
            ),
        )
    )

if auth_ctx.has_permission("compliance:read"):
    ops_pages.append(
        st.Page(
            "app_pages/compliance_reports.py",
            title="Cumplimiento y reportes Excel",
            icon=":material/policy:",
            url_path="compliance_reports",
            help=(
                "Evalua el porcentaje de hardening (8 controles de seguridad) y descarga "
                "el reporte ejecutivo multi-hoja en Excel (.xlsx)."
            ),
        )
    )

gov_pages = []
if auth_ctx.has_permission("automation:manage"):
    gov_pages.append(
        st.Page(
            "app_pages/automation_alerts.py",
            title="Programación, Drift y Telegram",
            icon=":material/schedule:",
            url_path="automation_alerts",
            help=(
                "Configura backups programados automaticos, deteccion de Configuration Drift "
                "y envio de alertas por Telegram."
            ),
        )
    )
if auth_ctx.has_permission("restconf:read") or auth_ctx.has_permission("logs:read"):
    gov_pages.append(
        st.Page(
            "app_pages/lab_logs.py",
            title="Cliente RESTCONF y auditoría",
            icon=":material/api:",
            url_path="lab_logs",
            help=(
                "Ejecuta peticiones RESTCONF validadas y consulta el historial completo "
                "de auditoria en SQLite con filtros avanzados."
            ),
        )
    )

if auth_ctx.has_permission("users:manage"):
    gov_pages.append(
        st.Page(
            "app_pages/users_admin.py",
            title="Usuarios y permisos",
            icon=":material/manage_accounts:",
            url_path="users_admin",
            help=(
                "Crea usuarios, asigna roles o permisos granulares, restablece contraseñas "
                "y gestiona cuentas bloqueadas o sesiones activas."
            ),
        )
    )

pages: dict[str, list[st.Page]] = {"Operaciones": ops_pages}
if gov_pages:
    pages["Administración y auditoría"] = gov_pages

current_page = st.navigation(pages, position="sidebar")

# 3. Controles globales de sesion en la barra lateral
with st.sidebar:
    st.markdown("### :material/hub: NetAuto DevNet")
    st.caption("Cisco SF300 · Huawei S5735 · RESTCONF · NETCONF")

    with st.container(border=True):
        st.markdown(f":material/person: **{auth_ctx.display_name}**")
        if auth_ctx.email:
            st.caption(auth_ctx.email)
        st.badge(
            ROLE_LABELS.get(auth_ctx.role, auth_ctx.role),
            icon=":material/verified_user:" if auth_ctx.auth_source != "local_dev" else ":material/settings:",
            color=ROLE_COLORS.get(auth_ctx.role, "gray"),
        )
        st.caption(f"{len(auth_ctx.permissions)} permiso(s) activos")

        if auth_ctx.auth_source in ("local_db", "oidc"):
            with st.container(horizontal=True):
                if auth_ctx.is_local_db and st.button(
                    "Contraseña",
                    icon=":material/lock_reset:",
                    key="sidebar_change_pw_btn",
                ):
                    show_change_own_password_dialog()
                if st.button(
                    "Salir",
                    icon=":material/logout:",
                    key="sidebar_logout_btn",
                ):
                    logout_current_session()

    if auth_ctx.auth_source == "local_dev":
        st.text_input(
            "Operador (trazabilidad)",
            key="operator_name",
            max_chars=48,
            help="Nombre que se registra en la base de auditoría SQLite para cada operación.",
        )

    with st.expander("Credenciales de equipos (sesión)", icon=":material/key:"):
        st.caption("Sobrescribe temporalmente credenciales SSH/RESTCONF en memoria; nunca se guardan en disco.")
        st.text_input(
            "Usuario SSH/API",
            key="sess_user",
            placeholder="Opcional",
        )
        st.text_input(
            "Contraseña SSH/API",
            key="sess_pass",
            type="password",
            placeholder="Opcional",
        )

    secrets_exists = (BASE_DIR / ".streamlit" / "secrets.toml").exists()
    env_exists = (BASE_DIR / ".env").exists()
    if secrets_exists:
        st.caption(":material/lock: `.streamlit/secrets.toml` detectado.")
    elif env_exists:
        st.caption(":material/lock: Archivo `.env` detectado en el proyecto.")
    else:
        st.caption(":material/info: Credenciales de red vía `.streamlit/secrets.toml` o `.env`.")

# Titulo uniforme manejado desde el entrypoint (las paginas hijas no repiten st.title)
st.title(current_page.title, icon=current_page.icon)

current_page.run()
