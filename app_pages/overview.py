"""Pagina de inicio: panel ejecutivo del inventario, monitor Online/Offline en vivo y actividad."""

from __future__ import annotations

from typing import Any

import pandas as pd
import streamlit as st

from auth_rbac import has_permission
from drivers import get_protocol_name, probe_inventory_concurrent
from models import DEVICE_TYPE_LABELS
from ui_helpers import (
    cached_audit_stats,
    cached_backup_index,
    cached_load_inventory,
    invalidate_inventory_cache,
    invalidate_operational_caches,
    render_mode_strip,
)

render_mode_strip()
st.caption(
    "Panel operativo multivendor: monitor de disponibilidad y latencia, cobertura de backups "
    "y actividad de cambios en Cisco SF300, Huawei S5735, RESTCONF y NETCONF."
)

try:
    devices = cached_load_inventory()
except Exception as inv_err:
    st.error(f"No se pudo cargar inventory.yaml: {inv_err}", title="Error de inventario")
    st.stop()

stats = cached_audit_stats()
backup_index = cached_backup_index()

with st.container(horizontal=True, vertical_alignment="center"):
    if has_permission("deploy:execute"):
        st.page_link("app_pages/deploy_vlans.py", label="Desplegar VLANs", icon=":material/rocket_launch:")
    if has_permission("backup:read") or has_permission("backup:execute"):
        st.page_link("app_pages/backups.py", label="Backups y diff", icon=":material/backup:")
    if has_permission("audit:execute"):
        st.page_link("app_pages/audit.py", label="Ejecutar auditoría", icon=":material/fact_check:")
    if has_permission("mac:search"):
        st.page_link("app_pages/mac_finder.py", label="Buscar MAC / Puerto", icon=":material/manage_search:")
    if has_permission("users:manage"):
        st.page_link("app_pages/users_admin.py", label="Usuarios y permisos", icon=":material/manage_accounts:")
    if st.button("Actualizar panel", icon=":material/refresh:", key="overview_refresh"):
        invalidate_inventory_cache()
        invalidate_operational_caches()
        st.rerun()

# KPIs principales en grid responsivo con tarjetas uniformes
devices_with_backup = sum(1 for d in devices if d["name"] in backup_index)
total_backups = sum(len(v) for v in backup_index.values())
telnet_count = sum(1 for d in devices if str(d.get("transport", "ssh")).lower() == "telnet")

with st.grid(4):
    st.metric(
        "Equipos registrados",
        value=len(devices),
        delta=f"{len({d.get('site', 'principal') for d in devices})} sitio(s)"
        + (f" · {telnet_count} Telnet" if telnet_count else ""),
        delta_color="off",
        border=True,
        height="stretch",
    )
    st.metric(
        "Cobertura de backups",
        value=f"{devices_with_backup}/{len(devices)}",
        delta=f"{total_backups} snapshots",
        delta_color="off",
        border=True,
        height="stretch",
    )
    st.metric(
        "Tasa de éxito",
        value=f"{stats['success_rate']:.1f}%",
        delta=f"{stats['ok_count']} OK / {stats['error_count']} error",
        delta_color="off",
        border=True,
        height="stretch",
    )
    st.metric(
        "Eventos auditados",
        value=stats["total"],
        delta=f"{len(stats['distinct_actions'])} tipo(s) de acción",
        delta_color="off",
        border=True,
        height="stretch",
    )


# ---------------------------------------------------------------------------
# Monitor Online/Offline + Latencia en vivo (fragmento independiente)
# ---------------------------------------------------------------------------
@st.fragment
def live_reachability_monitor(dev_list: list[dict[str, Any]]) -> None:
    with st.container(border=True):
        with st.container(horizontal=True, vertical_alignment="center"):
            st.subheader("Monitor de conectividad y latencia en vivo", icon=":material/network_ping:")
            timeout_s = st.number_input(
                "Timeout (s)",
                min_value=0.5,
                max_value=5.0,
                value=1.5,
                step=0.5,
                key="overview_probe_timeout",
            )
            run_probe = st.button(
                "Sondear equipos ahora",
                type="primary",
                icon=":material/sensors:",
                disabled=not dev_list,
                key="overview_probe_btn",
            )

        if run_probe and dev_list:
            with st.spinner(f"Verificando conectividad TCP en {len(dev_list)} equipo(s)..."):
                st.session_state["last_reachability"] = probe_inventory_concurrent(
                    dev_list, timeout=float(timeout_s), max_workers=12
                )

        probe_results: list[dict[str, Any]] = st.session_state.get("last_reachability", [])
        if not probe_results:
            st.caption(
                "Pulsa **Sondear equipos ahora** para verificar en paralelo qué switches están "
                "**ONLINE / OFFLINE** en sus puertos reales (SSH 22, Telnet 23, HTTPS 443, NETCONF 830) y medir su latencia."
            )
            return

        online_list = [r for r in probe_results if r["online"]]
        offline_list = [r for r in probe_results if not r["online"]]
        avg_lat = (
            round(sum(float(r["latency_ms"]) for r in online_list) / len(online_list), 1)
            if online_list
            else 0.0
        )

        with st.container(horizontal=True, vertical_alignment="center"):
            st.badge(f"Online: {len(online_list)}", icon=":material/check_circle:", color="green")
            st.badge(
                f"Offline: {len(offline_list)}",
                icon=":material/cloud_off:",
                color="red" if offline_list else "gray",
            )
            st.badge(f"Latencia prom.: {avg_lat} ms", icon=":material/speed:", color="blue")
            st.caption(f"Último sondeo: {probe_results[0]['checked_at']}")

        c_tbl, c_lat = st.columns([3, 2])
        with c_tbl:
            probe_df = pd.DataFrame(
                [
                    {
                        "Equipo": r["device"],
                        "Host": r["host"],
                        "Puerto": r["port"],
                        "Transporte": r["transport"].upper(),
                        "Estado": r["status"],
                        "Latencia (ms)": r["latency_ms"],
                        "Error": r["error"],
                    }
                    for r in probe_results
                ]
            )
            st.dataframe(
                probe_df,
                hide_index=True,
                key="overview_reachability_table",
                alt="Estado Online u Offline y latencia TCP en milisegundos de cada equipo del inventario.",
                column_config={
                    "Equipo": st.column_config.TextColumn("Equipo", pinned=True),
                    "Puerto": st.column_config.NumberColumn("Puerto", format="%d"),
                    "Latencia (ms)": st.column_config.NumberColumn("Latencia (ms)", format="%.1f ms"),
                },
            )
        with c_lat:
            if online_list:
                lat_df = pd.DataFrame(
                    [{"Equipo": r["device"], "Latencia (ms)": r["latency_ms"]} for r in online_list]
                )
                st.echarts_chart(
                    {
                        "tooltip": {"trigger": "axis", "axisPointer": {"type": "shadow"}},
                        "grid": {"left": "3%", "right": "8%", "top": 12, "bottom": 10, "containLabel": True},
                        "dataset": {"source": lat_df},
                        "xAxis": {"type": "value", "name": "ms"},
                        "yAxis": {"type": "category"},
                        "series": [
                            {
                                "type": "bar",
                                "encode": {"x": "Latencia (ms)", "y": "Equipo"},
                                "barMaxWidth": 24,
                                "label": {"show": True, "position": "right"},
                            }
                        ],
                    },
                    height=220,
                    alt="Latencia TCP en milisegundos de los equipos actualmente en línea.",
                )
            else:
                st.warning("Ningún equipo respondió en el último sondeo.", icon=":material/cloud_off:")


live_reachability_monitor(devices)

# Graficos ejecutivos con ECharts nativo
col_left, col_right = st.columns(2)

with col_left:
    with st.container(border=True, height="stretch"):
        st.subheader("Distribución por plataforma", icon=":material/router:")
        if devices:
            counts_by_type: dict[str, int] = {}
            for dev in devices:
                label = DEVICE_TYPE_LABELS.get(dev["device_type"], dev["device_type"])
                counts_by_type[label] = counts_by_type.get(label, 0) + 1
            platform_df = pd.DataFrame(
                [{"Plataforma": k, "Equipos": v} for k, v in counts_by_type.items()]
            )
            st.echarts_chart(
                {
                    "tooltip": {"trigger": "axis", "axisPointer": {"type": "shadow"}},
                    "grid": {"left": "3%", "right": "6%", "top": 20, "bottom": 10, "containLabel": True},
                    "dataset": {"source": platform_df},
                    "xAxis": {"type": "value", "minInterval": 1},
                    "yAxis": {"type": "category"},
                    "series": [
                        {
                            "type": "bar",
                            "encode": {"x": "Equipos", "y": "Plataforma"},
                            "barMaxWidth": 28,
                            "label": {"show": True, "position": "right"},
                        }
                    ],
                },
                height=260,
                alt="Cantidad de equipos registrados en el inventario agrupados por plataforma y protocolo.",
            )
        else:
            st.caption("Agrega equipos en el inventario para ver la distribución por plataforma.")

with col_right:
    with st.container(border=True, height="stretch"):
        st.subheader("Actividad operativa por acción", icon=":material/history:")
        if stats["by_action"]:
            action_df = pd.DataFrame(
                [
                    {
                        "Acción": item["action"],
                        "Exitosas": item["ok"],
                        "Errores": item["error"],
                    }
                    for item in stats["by_action"]
                ]
            )
            st.echarts_chart(
                {
                    "tooltip": {"trigger": "axis", "axisPointer": {"type": "shadow"}},
                    "legend": {"top": 0},
                    "grid": {"left": "3%", "right": "4%", "top": 36, "bottom": 10, "containLabel": True},
                    "dataset": {"source": action_df},
                    "xAxis": {"type": "category"},
                    "yAxis": {"type": "value", "minInterval": 1},
                    "series": [
                        {"type": "bar", "stack": "total", "barMaxWidth": 36},
                        {"type": "bar", "stack": "total", "barMaxWidth": 36},
                    ],
                },
                height=260,
                alt="Operaciones registradas por tipo de acción separadas en resultados exitosos y errores.",
            )
        else:
            st.caption(
                "Aún no hay operaciones registradas en SQLite. Ejecuta un backup o auditoría para poblar esta vista."
            )

# Tabla de salud operativa por equipo
st.subheader("Salud operativa por equipo", icon=":material/fact_check:")
if devices:
    latest_map = stats["latest_per_device"]
    probe_map = {r["device"]: r for r in st.session_state.get("last_reachability", [])}
    health_rows = []
    for dev in devices:
        name = dev["name"]
        dev_events = latest_map.get(name, {})
        last_bk = backup_index.get(name, [None])[0]
        last_audit = dev_events.get("audit")
        last_deploy = dev_events.get("deploy_vlans") or dev_events.get("rollback_vlans")
        probe = probe_map.get(name)

        audit_status = f"{last_audit['status']} ({last_audit['timestamp'][:16]})" if last_audit else "Sin auditoría"
        deploy_status = (
            f"{last_deploy['status']} ({last_deploy['timestamp'][:16]})" if last_deploy else "Sin cambios"
        )
        reach_str = (
            f"ONLINE ({probe['latency_ms']} ms)"
            if probe and probe["online"]
            else ("OFFLINE" if probe else "Sin sondeo")
        )
        health_rows.append(
            {
                "Equipo": name,
                "Host": dev["host"],
                "Protocolo": get_protocol_name(dev["device_type"], str(dev.get("transport", "ssh"))),
                "Conectividad": reach_str,
                "Sitio": dev.get("site", ""),
                "Último backup": last_bk["modified"] if last_bk else "Pendiente",
                "Snapshots": len(backup_index.get(name, [])),
                "Última auditoría": audit_status,
                "Último despliegue": deploy_status,
            }
        )
    st.dataframe(
        pd.DataFrame(health_rows),
        hide_index=True,
        key="overview_health_table",
        alt="Resumen de salud operativa por equipo incluyendo conectividad, último backup, snapshots, auditoría y despliegue.",
        column_config={
            "Equipo": st.column_config.TextColumn("Equipo", pinned=True),
            "Snapshots": st.column_config.NumberColumn("Snapshots", format="%d"),
        },
    )
else:
    st.info(
        "No hay equipos en inventory.yaml. Dirígete a Inventario de red para registrar tu primer equipo.",
        icon=":material/info:",
    )
