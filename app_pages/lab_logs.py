"""Cliente RESTCONF validado + explorador de auditoria SQLite con filtros y exportacion."""

from __future__ import annotations

import io
import json

import pandas as pd
import streamlit as st
from pydantic import ValidationError

from auth_rbac import has_permission, require_permission
from drivers import run_restconf_explorer
from ui_helpers import (
    cached_audit_stats,
    cached_load_inventory,
    cached_query_audit_events,
    get_session_actor,
    invalidate_operational_caches,
    render_mode_strip,
)

render_mode_strip()
if not (has_permission("restconf:read") or has_permission("logs:read")):
    require_permission("logs:read", "acceder al cliente RESTCONF y logs de auditoría")
st.caption(
    "Ejecuta peticiones RESTCONF con validación de host/ruta y consulta el historial completo "
    "de operaciones almacenado en SQLite (`logs/audit.db`)."
)

actor = get_session_actor()

try:
    devices = cached_load_inventory()
except Exception:
    devices = []

# ---------------------------------------------------------------------------
# 1. Cliente RESTCONF de produccion validado y auditado
# ---------------------------------------------------------------------------
if has_permission("restconf:read"):
    with st.container(border=True):
        st.subheader("Cliente RESTCONF (YANG / JSON)", icon=":material/api:")
        st.caption(
            "Todas las peticiones quedan registradas en SQLite y requieren credenciales válidas "
            "de la barra lateral o `secrets.toml` / `.env`."
        )

        rc1, rc2, rc3 = st.columns([2, 1, 1], vertical_alignment="bottom")
        default_host = next(
            (d["host"] for d in devices if d["device_type"] == "iosxe_restconf"),
            "",
        )
        rc_host = rc1.text_input(
            "Host RESTCONF (IP o FQDN)",
            value=default_host,
            placeholder="ej. 10.10.20.1",
            key="rc_host",
        )
        rc_port = rc2.number_input("Puerto HTTPS", min_value=1, max_value=65535, value=443, key="rc_port")
        allowed_methods = (
            ["GET", "PATCH", "POST", "PUT", "DELETE"] if has_permission("restconf:write") else ["GET"]
        )
        rc_method = rc3.selectbox(
            "Verbo HTTP",
            options=allowed_methods,
            key="rc_method",
            help="Los verbos de escritura (PATCH/POST/PUT/DELETE) requieren el permiso `restconf:write`.",
        )

        preset_ep = st.selectbox(
            "Endpoint YANG predefinido",
            options=[
                "/restconf/data/ietf-interfaces:interfaces",
                "/restconf/data/Cisco-IOS-XE-native:native/version",
                "/restconf/data/Cisco-IOS-XE-native:native/vlan",
                "/restconf/data/Cisco-IOS-XE-native:native/hostname",
            ],
            key="rc_preset_ep",
        )
        rc_endpoint = st.text_input("Ruta RESTCONF", value=preset_ep, key="rc_endpoint")
        rc_verify_ssl = st.toggle(
            "Verificar certificado TLS",
            value=True,
            key="rc_verify_ssl",
            help="Mantén activado para validar el certificado del equipo contra la CA del sistema.",
        )

        rc_body = ""
        if rc_method in ("PATCH", "POST", "PUT"):
            rc_body = st.text_area(
                "Cuerpo JSON (YANG)",
                value=json.dumps({"Cisco-IOS-XE-native:hostname": "ROUTER-CORE-01"}, indent=2),
                height=130,
                key="rc_body",
            )

        is_mutating = rc_method != "GET"
        can_send = bool(rc_host.strip())
        if is_mutating:
            confirm_mut = st.checkbox(
                f"Confirmo ejecutar una petición de escritura ({rc_method}) contra {rc_host or 'el host destino'}.",
                key="rc_confirm_mut",
            )
            can_send = can_send and confirm_mut

        if st.button(
            "Enviar petición RESTCONF",
            type="primary",
            icon=":material/play_arrow:",
            disabled=not can_send,
            key="rc_send_btn",
        ):
            sess_user = str(st.session_state.get("sess_user", "")).strip()
            sess_pass = str(st.session_state.get("sess_pass", ""))
            try:
                res = run_restconf_explorer(
                    host=rc_host,
                    port=int(rc_port),
                    endpoint=rc_endpoint,
                    method=rc_method,
                    username=sess_user,
                    password=sess_pass,
                    body_json=rc_body,
                    verify_ssl=rc_verify_ssl,
                    actor=actor,
                )
                invalidate_operational_caches()
                st.session_state["last_restconf_response"] = res
            except ValidationError as verr:
                details = "\n".join(f"- **{e['loc'][0]}**: {e['msg']}" for e in verr.errors())
                st.error(details, title="Petición RESTCONF inválida", icon=":material/error:")
            except Exception as exc:
                invalidate_operational_caches()
                st.error(f"Error en petición RESTCONF: {exc}", title="Error de ejecución", icon=":material/error:")

        if st.session_state.get("last_restconf_response"):
            last_rc = st.session_state["last_restconf_response"]
            with st.container(horizontal=True, vertical_alignment="center"):
                if last_rc["ok"]:
                    st.badge(f"HTTP {last_rc['status_code']}", icon=":material/check_circle:", color="green")
                else:
                    st.badge(f"HTTP {last_rc['status_code']}", icon=":material/error:", color="red")
                st.caption(f"**{last_rc['method']}** `{last_rc['url']}` ({last_rc.get('duration_ms', 0)} ms)")
            st.code(last_rc["response"], language="json")


# ---------------------------------------------------------------------------
# 2. Fragmento independiente: Explorador de auditoria SQLite
# ---------------------------------------------------------------------------
@st.fragment
def audit_log_explorer_panel() -> None:
    stats = cached_audit_stats()
    with st.container(border=True):
        with st.container(horizontal=True, vertical_alignment="center"):
            st.subheader("Registro de auditoría (SQLite)", icon=":material/history:")
            if st.button("Actualizar logs", icon=":material/refresh:", key="logs_refresh_btn"):
                invalidate_operational_caches()
                st.rerun(scope="fragment")

        f1, f2, f3, f4 = st.columns([2, 1, 1, 1], vertical_alignment="bottom")
        search_q = f1.text_input(
            "Buscar en logs",
            type="search",
            live="300ms",
            placeholder="Equipo, operador, mensaje...",
            key="logs_search",
        )
        action_filter = f2.selectbox(
            "Acción",
            options=["Todas", *stats["distinct_actions"]],
            key="logs_action",
        )
        device_filter = f3.selectbox(
            "Equipo",
            options=["Todos", *stats["distinct_devices"]],
            key="logs_device",
        )
        status_filter = f4.selectbox(
            "Estado",
            options=["Todos", "OK", "ERROR"],
            key="logs_status",
        )

        events = cached_query_audit_events(
            limit=250,
            device=None if device_filter == "Todos" else device_filter,
            action=None if action_filter == "Todas" else action_filter,
            status=None if status_filter == "Todos" else status_filter,
            search=search_q or None,
        )

        if events:
            log_df = pd.DataFrame(
                [
                    {
                        "Fecha": e["timestamp"],
                        "Operador": e["actor"],
                        "Acción": e["action"],
                        "Equipo": e["device"],
                        "Protocolo": e["protocol"],
                        "Estado": e["status"],
                        "Duración (ms)": e["duration_ms"],
                        "Diff": e["diff_summary"],
                        "Detalle": e["message"],
                    }
                    for e in events
                ]
            )
            st.caption(f"Mostrando **{len(log_df)}** evento(s) más recientes de `logs/audit.db`.")
            st.dataframe(
                log_df,
                hide_index=True,
                key="logs_sqlite_table",
                alt="Registro de auditoría de operaciones almacenado en SQLite con fecha, operador, equipo, estado y detalle.",
                column_config={
                    "Fecha": st.column_config.TextColumn("Fecha", pinned=True),
                    "Duración (ms)": st.column_config.NumberColumn("Duración (ms)", format="%d"),
                },
            )

            csv_buf = io.StringIO()
            log_df.to_csv(csv_buf, index=False)
            with st.container(horizontal=True):
                st.download_button(
                    "Exportar CSV",
                    data=csv_buf.getvalue(),
                    file_name="audit_log_netauto.csv",
                    mime="text/csv",
                    icon=":material/download:",
                    key="logs_export_csv",
                )
                st.download_button(
                    "Exportar JSON",
                    data=json.dumps(events, indent=2, ensure_ascii=False),
                    file_name="audit_log_netauto.json",
                    mime="application/json",
                    icon=":material/code:",
                    key="logs_export_json",
                )
        else:
            st.info(
                "No se encontraron eventos con los filtros actuales.",
                icon=":material/info:",
            )


if has_permission("logs:read"):
    audit_log_explorer_panel()
