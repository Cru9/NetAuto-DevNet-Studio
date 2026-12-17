"""Auditoria concurrente de solo lectura con parseo de VLANs (TextFSM/regex) y exportacion CSV."""

from __future__ import annotations

import io
from typing import Any

import pandas as pd
import streamlit as st

from auth_rbac import require_permission
from drivers import run_audits_concurrent
from ui_helpers import (
    cached_load_inventory,
    get_device_creds,
    get_session_actor,
    invalidate_operational_caches,
    render_mode_strip,
)

render_mode_strip()
require_permission("audit:execute", "ejecutar auditorías de solo lectura")
st.caption(
    "Inspecciona versión, tabla de VLANs parseada (NTC-Templates / TextFSM) e interfaces "
    "en paralelo sin realizar cambios en los equipos."
)

try:
    devices = cached_load_inventory()
except Exception as inv_err:
    st.error(f"Error cargando inventory.yaml: {inv_err}", title="Error de inventario")
    st.stop()

actor = get_session_actor()

with st.container(border=True):
    st.subheader("Configurar auditoría en paralelo", icon=":material/fact_check:")
    col_sel, col_workers = st.columns([3, 1], vertical_alignment="bottom")
    audit_targets = col_sel.multiselect(
        "Equipos a auditar",
        options=[d["name"] for d in devices],
        default=[d["name"] for d in devices],
        key="audit_targets",
    )
    audit_workers = col_workers.number_input(
        "Hilos paralelos",
        min_value=1,
        max_value=10,
        value=min(5, max(1, len(devices))),
        step=1,
        key="audit_workers",
    )

    if st.button(
        "Ejecutar auditoría",
        type="primary",
        icon=":material/play_arrow:",
        disabled=not audit_targets,
        key="audit_run_btn",
    ):
        selected_devs = [d for d in devices if d["name"] in audit_targets]
        with st.status(
            f"Auditando {len(selected_devs)} equipo(s) en paralelo...",
            expanded=True,
        ) as status_box:
            results = run_audits_concurrent(
                selected_devs,
                creds_provider=get_device_creds,
                max_workers=int(audit_workers),
                actor=actor,
            )
            ok_count = sum(1 for r in results if r["ok"])
            for r in results:
                icon = ":material/check_circle:" if r["ok"] else ":material/error:"
                st.write(
                    f"{icon} **{r['device']}** ({r['status']}, {r.get('vlan_count', 0)} VLANs, "
                    f"{r.get('duration_ms', 0)} ms)"
                )
            status_box.update(
                label=f"Auditoría completada: {ok_count}/{len(results)} equipos OK",
                state="complete" if ok_count == len(results) else "error",
            )
        st.session_state["last_audit"] = results
        invalidate_operational_caches()

if st.session_state.get("last_audit"):
    results: list[dict[str, Any]] = st.session_state["last_audit"]
    ok_total = sum(1 for r in results if r["ok"])
    err_total = len(results) - ok_total
    vlans_total = sum(int(r.get("vlan_count", 0)) for r in results)

    with st.grid(4):
        st.metric("Equipos auditados", len(results), border=True, height="stretch")
        st.metric("Exitosos", ok_total, border=True, height="stretch")
        st.metric("Con error", err_total, border=True, height="stretch")
        st.metric("VLANs detectadas", vlans_total, border=True, height="stretch")

    summary_df = pd.DataFrame(
        [
            {
                "Equipo": r["device"],
                "Host": r["host"],
                "Plataforma": r["device_type"],
                "Protocolo": r["protocol"],
                "Estado": r["status"],
                "VLANs detectadas": r.get("vlan_count", 0),
                "Duración (ms)": r.get("duration_ms", 0),
                "Error": r["error"],
            }
            for r in results
        ]
    )
    st.dataframe(
        summary_df,
        hide_index=True,
        key="audit_summary_table",
        alt="Resumen de la última auditoría de solo lectura con estado, cantidad de VLANs y duración por equipo.",
        column_config={
            "Equipo": st.column_config.TextColumn("Equipo", pinned=True),
            "VLANs detectadas": st.column_config.NumberColumn("VLANs", format="%d"),
            "Duración (ms)": st.column_config.NumberColumn("Duración (ms)", format="%d"),
        },
    )

    csv_buf = io.StringIO()
    summary_df.to_csv(csv_buf, index=False)
    st.download_button(
        "Descargar resumen CSV",
        data=csv_buf.getvalue(),
        file_name="auditoria_red.csv",
        mime="text/csv",
        icon=":material/download:",
        key="audit_download_csv",
    )

    st.subheader("Detalle por equipo", icon=":material/visibility:")
    for idx, r in enumerate(results):
        detail_exp = st.expander(
            f"{r['device']} ({r['status']} — {r.get('vlan_count', 0)} VLANs)",
            icon=":material/router:",
            on_change="rerun",
        )
        if detail_exp.open:
            with detail_exp:
                if r["error"]:
                    st.error(r["error"], icon=":material/error:")
                else:
                    if r.get("parsed_vlans"):
                        st.markdown("**VLANs estructuradas (parser TextFSM / regex)**")
                        st.dataframe(
                            pd.DataFrame(r["parsed_vlans"]),
                            hide_index=True,
                            key=f"audit_vlans_{idx}_{r['device']}",
                            alt=f"Tabla estructurada de VLANs parseadas para el equipo {r['device']}.",
                        )
                    for key, out in r["outputs"].items():
                        st.markdown(f"**Salida cruda: {key.upper()}**")
                        st.code(out, language="text")
else:
    st.info(
        "Selecciona uno o más equipos y pulsa **Ejecutar auditoría** para inspeccionar su estado actual.",
        icon=":material/info:",
    )
