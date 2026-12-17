"""Buscador global de direcciones MAC y puertos fisicos en paralelo (Cisco SF300 + Huawei + IOS-XE)."""

from __future__ import annotations

import io
from typing import Any

import pandas as pd
import streamlit as st

from auth_rbac import require_permission
from drivers import search_mac_concurrent
from models import normalize_mac_query
from ui_helpers import (
    cached_load_inventory,
    get_device_creds,
    get_session_actor,
    invalidate_operational_caches,
    render_mode_strip,
)

render_mode_strip()
require_permission("mac:search", "buscar direcciones MAC y localizar puertos en los switches")
st.caption(
    "Consulta en paralelo la tabla MAC de tus switches (SSH, Telnet o RESTCONF), normaliza "
    "cualquier formato (`AA:BB:CC:DD:EE:FF`, `aabb-ccdd-eeff`, `aabb.ccdd.eeff` o sufijo parcial) "
    "y distingue puertos de acceso frente a posibles uplinks/trunks."
)

try:
    devices = cached_load_inventory()
except Exception as inv_err:
    st.error(f"Error cargando inventory.yaml: {inv_err}", title="Error de inventario")
    st.stop()

supported_devices = [
    d for d in devices if d["device_type"] in ("cisco_s300", "huawei", "iosxe_restconf")
]
actor = get_session_actor()

with st.container(border=True):
    st.subheader("Localizar equipo por dirección MAC", icon=":material/manage_search:")

    all_sites = sorted({d.get("site", "principal") for d in supported_devices})
    f1, f2, f3 = st.columns([2, 1, 1], vertical_alignment="bottom")
    mac_input = f1.text_input(
        "Dirección MAC (completa o parcial, mín. 4 hex)",
        placeholder="Ej. AA:BB:CC:DD:EE:FF · aabb-ccdd-eeff · 1a:2b",
        max_chars=32,
        key="mac_query_input",
    )
    site_filter = f2.selectbox(
        "Filtrar por sitio",
        options=["Todos", *all_sites],
        key="mac_site_filter",
    )
    max_workers = f3.number_input(
        "Hilos paralelos",
        min_value=1,
        max_value=10,
        value=min(6, max(1, len(supported_devices))),
        step=1,
        key="mac_workers",
    )

    candidate_devs = [
        d for d in supported_devices if site_filter == "Todos" or d.get("site", "") == site_filter
    ]
    selected_names = st.multiselect(
        "Switches donde buscar",
        options=[d["name"] for d in candidate_devs],
        default=[d["name"] for d in candidate_devs],
        key="mac_target_switches",
    )

    if st.button(
        "Buscar MAC en paralelo",
        type="primary",
        icon=":material/manage_search:",
        disabled=(not mac_input.strip()) or (not selected_names),
        key="mac_search_btn",
    ):
        try:
            normalize_mac_query(mac_input)
        except ValueError as err:
            st.error(str(err), title="Formato MAC inválido", icon=":material/error:")
        else:
            targets = [d for d in candidate_devs if d["name"] in selected_names]
            with st.status(
                f"Consultando tabla MAC en {len(targets)} switch(es) en paralelo...",
                expanded=True,
            ) as status_box:
                res = search_mac_concurrent(
                    targets,
                    creds_provider=get_device_creds,
                    mac_query=mac_input,
                    max_workers=int(max_workers),
                    actor=actor,
                )
                for st_row in res["device_statuses"]:
                    if st_row["ok"]:
                        st.write(
                            f":material/check_circle: **{st_row['device']}** "
                            f"({st_row['total_table_entries']} MACs en tabla, "
                            f"{len(st_row['matches'])} coincidencia/s, {st_row['duration_ms']} ms)"
                        )
                    else:
                        st.write(f":material/error: **{st_row['device']}**: {st_row['error']}")

                status_box.update(
                    label=(
                        f"Búsqueda finalizada: {res['total_matches']} coincidencia(s) en "
                        f"{res['queried_devices']} switch(es)"
                    ),
                    state="complete" if res["error_count"] == 0 else "error",
                )
            st.session_state["last_mac_search"] = res
            invalidate_operational_caches()

# Resultados persistentes de la ultima busqueda
if st.session_state.get("last_mac_search"):
    res: dict[str, Any] = st.session_state["last_mac_search"]
    with st.grid(4):
        st.metric("Coincidencias", res["total_matches"], border=True, height="stretch")
        st.metric("Switches consultados", res["queried_devices"], border=True, height="stretch")
        st.metric("Switches con error", res["error_count"], border=True, height="stretch")
        st.metric("Duración total", f"{res['duration_ms']} ms", border=True, height="stretch")

    st.subheader(f"Resultados encontrados (`{res['query_hex']}`)", icon=":material/lan:")
    if res["matches"]:
        matches_df = pd.DataFrame(res["matches"])
        st.dataframe(
            matches_df,
            hide_index=True,
            key="mac_matches_table",
            alt="Coincidencias de direcciones MAC encontradas con switch, VLAN, puerto físico y rol del puerto.",
            column_config={
                "Switch": st.column_config.TextColumn("Switch", pinned=True),
                "MAC": st.column_config.TextColumn("MAC"),
                "Puerto": st.column_config.TextColumn("Puerto"),
            },
        )
        csv_buf = io.StringIO()
        matches_df.to_csv(csv_buf, index=False)
        st.download_button(
            "Descargar resultados CSV",
            data=csv_buf.getvalue(),
            file_name=f"mac_search_{res['query_hex']}.csv",
            mime="text/csv",
            icon=":material/download:",
            key="mac_download_csv",
        )
    else:
        st.info(
            "No se encontraron coincidencias para esa dirección MAC en los switches consultados.",
            icon=":material/info:",
        )

    diag_exp = st.expander(
        "Estado detallado por switch consultado",
        icon=":material/visibility:",
        on_change="rerun",
    )
    if diag_exp.open:
        with diag_exp:
            status_df = pd.DataFrame(
                [
                    {
                        "Switch": s["device"],
                        "Host": s["host"],
                        "Protocolo": s["protocol"],
                        "Estado": "OK" if s["ok"] else "ERROR",
                        "MACs en tabla": s["total_table_entries"],
                        "Coincidencias": len(s["matches"]),
                        "Duración (ms)": s["duration_ms"],
                        "Error": s["error"],
                    }
                    for s in res["device_statuses"]
                ]
            )
            st.dataframe(
                status_df,
                hide_index=True,
                key="mac_switch_status_table",
                alt="Diagnóstico de consulta por switch durante la búsqueda global de MAC.",
                column_config={
                    "MACs en tabla": st.column_config.NumberColumn("MACs en tabla", format="%d"),
                    "Coincidencias": st.column_config.NumberColumn("Coincidencias", format="%d"),
                    "Duración (ms)": st.column_config.NumberColumn("Duración (ms)", format="%d"),
                },
            )
else:
    st.info(
        "Ingresa una dirección MAC completa o parcial y pulsa **Buscar MAC en paralelo** para localizar el puerto físico.",
        icon=":material/info:",
    )
