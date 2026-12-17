"""Helpers compartidos de UI, cache y estado de sesion para NetAuto DevNet Studio."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

import streamlit as st

from audit_logger import get_audit_stats, query_audit_events
from auth_rbac import ROLE_COLORS, ROLE_LABELS, get_auth_context
from net_utils import (
    BACKUPS_DIR,
    get_env_credentials,
    load_inventory,
    load_vlans_list,
)


@st.cache_data(ttl="30s", max_entries=16, show_spinner=False)
def cached_load_inventory() -> list[dict[str, Any]]:
    """Carga el inventario YAML con cache de corta duracion."""
    return load_inventory()


@st.cache_data(ttl="30s", max_entries=16, show_spinner=False)
def cached_load_vlans() -> list[dict[str, Any]]:
    """Carga el intent declarativo de VLANs con cache."""
    return load_vlans_list()


@st.cache_data(ttl="15s", max_entries=16, show_spinner=False)
def cached_audit_stats() -> dict[str, Any]:
    """Obtiene metricas agregadas de auditoria desde SQLite."""
    return get_audit_stats()


@st.cache_data(ttl="15s", max_entries=64, show_spinner=False)
def cached_query_audit_events(
    limit: int = 200,
    device: str | None = None,
    action: str | None = None,
    status: str | None = None,
    simulate: bool | None = None,
    search: str | None = None,
) -> list[dict[str, Any]]:
    """Consulta eventos filtrados en SQLite con cache."""
    return query_audit_events(
        limit=limit,
        device=device,
        action=action,
        status=status,
        simulate=simulate,
        search=search,
    )


@st.cache_data(ttl="15s", max_entries=32, show_spinner=False)
def cached_backup_index() -> dict[str, list[dict[str, Any]]]:
    """Indexa los archivos de backup disponibles por equipo."""
    index: dict[str, list[dict[str, Any]]] = {}
    if not BACKUPS_DIR.exists():
        return index
    for dev_dir in sorted(BACKUPS_DIR.iterdir(), key=lambda p: p.name):
        if not dev_dir.is_dir() or dev_dir.name == "latest":
            continue
        entries: list[dict[str, Any]] = []
        for cfg in sorted(dev_dir.glob("*.cfg"), key=lambda p: p.stat().st_mtime, reverse=True):
            stat = cfg.stat()
            entries.append(
                {
                    "name": cfg.name,
                    "path": str(cfg),
                    "size_bytes": stat.st_size,
                    "modified": datetime.fromtimestamp(stat.st_mtime).strftime(
                        "%Y-%m-%d %H:%M:%S"
                    ),
                }
            )
        if entries:
            index[dev_dir.name] = entries
    return index


def invalidate_inventory_cache() -> None:
    cached_load_inventory.clear()


def invalidate_vlans_cache() -> None:
    cached_load_vlans.clear()


def invalidate_operational_caches() -> None:
    cached_audit_stats.clear()
    cached_query_audit_events.clear()
    cached_backup_index.clear()


def get_session_actor() -> str:
    ctx = get_auth_context()
    return ctx.actor_id


def _get_secrets_device_creds(prefix: str) -> dict[str, str]:
    """Lee credenciales de [devices.<PREFIX>] desde st.secrets si existe."""
    try:
        if "devices" not in st.secrets:
            return {}
        devices_sec = st.secrets["devices"]
        block = devices_sec.get(prefix) or devices_sec.get(prefix.lower())
        if not block:
            return {}
        return {
            "username": str(block.get("user") or block.get("username") or ""),
            "password": str(block.get("pass") or block.get("password") or ""),
            "secret": str(block.get("secret") or ""),
        }
    except Exception:
        return {}


def get_device_creds(device: dict[str, Any]) -> dict[str, str]:
    """Prioridad: credenciales de sesion > st.secrets[devices] > .env."""
    prefix = str(device.get("cred_prefix", "NET")).upper()
    creds = get_env_credentials(device)
    sec_creds = _get_secrets_device_creds(prefix)
    if sec_creds.get("username"):
        creds["username"] = sec_creds["username"]
    if sec_creds.get("password"):
        creds["password"] = sec_creds["password"]
    if sec_creds.get("secret"):
        creds["secret"] = sec_creds["secret"]

    override_user = str(st.session_state.get("sess_user", "")).strip()
    override_pass = str(st.session_state.get("sess_pass", ""))
    if override_user:
        creds["username"] = override_user
    if override_pass:
        creds["password"] = override_pass
    return creds


def render_mode_strip() -> None:
    """Muestra una franja compacta con el rol RBAC y operador autenticado."""
    ctx = get_auth_context()
    with st.container(horizontal=True, vertical_alignment="center"):
        st.badge(
            ROLE_LABELS.get(ctx.role, ctx.role),
            icon=":material/verified_user:" if ctx.auth_source != "local_dev" else ":material/settings:",
            color=ROLE_COLORS.get(ctx.role, "gray"),
        )
        st.caption(f"Operador: **{ctx.actor_id}**")


def read_backup_file(path_str: str) -> str:
    return Path(path_str).read_text(encoding="utf-8")
