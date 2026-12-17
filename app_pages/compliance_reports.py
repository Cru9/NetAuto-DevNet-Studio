"""Auditoria de cumplimiento (Hardening %) y exportacion ejecutiva a Excel (.xlsx multi-hoja)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

import pandas as pd
import streamlit as st

from auth_rbac import require_permission
from compliance_engine import evaluate_fleet_compliance
from excel_exporter import build_executive_excel
from ui_helpers import (
    cached_audit_stats,
    cached_backup_index,
    cached_load_inventory,
    cached_query_audit_events,
    get_device_creds,
    get_session_actor,
    invalidate_operational_caches,
    render_mode_strip,
)

render_mode_strip()
require_permission("compliance:read", "ejecutar auditorías de cumplimiento y exportar reportes ejecutivos")
st.caption(
    "Evalúa 8 controles institucionales de seguridad (SSH, Telnet, HTTP, SNMP, AAA, NTP, Syslog y Banner) "
    "sobre tus switches y descarga un libro Excel (`.xlsx`) ejecutivo multi-hoja listo para auditorías."
)

try:
    devices = cached_load_inventory()
except Exception as inv_err:
    st.error(f"Error cargando inventory.yaml: {inv_err}", title="Error de inventario")
    st.stop()

actor = get_session_actor()
backup_index = cached_backup_index()

# 1. Controles de evaluacion y exportacion Excel
with st.container(border=True):
    st.subheader("Evaluación de Hardening y Reporte Ejecutivo", icon=":material/policy:")
    c1, c2 = st.columns([2, 1], vertical_alignment="bottom")
    eval_source = c1.segmented_control(
        "Fuente de configuración a auditar",
        options=["Último backup guardado (rápido)", "Descargar running-config en vivo"],
        default="Último backup guardado (rápido)",
        key="comp_eval_source",
        width="stretch",
    )
    run_eval = c2.button(
        "Ejecutar auditoría de cumplimiento",
        type="primary",
        icon=":material/verified:",
        disabled=not devices,
        width="stretch",
        key="comp_run_btn",
    )

if run_eval or "last_compliance_report" not in st.session_state:
    fetch_live = run_eval and eval_source == "Descargar running-config en vivo"
    with st.spinner("Evaluando controles de hardening en la flota..."):
        report = evaluate_fleet_compliance(
            devices,
            fetch_live=fetch_live,
            creds_provider=get_device_creds if fetch_live else None,
            actor=actor,
            log_result=bool(run_eval),
        )
    st.session_state["last_compliance_report"] = report
    if run_eval:
        invalidate_operational_caches()

report: dict[str, Any] = st.session_state["last_compliance_report"]

# 2. KPIs de cumplimiento
with st.grid(4):
    st.metric(
        "Cumplimiento promedio",
        f"{report['avg_score']:.1f}%",
        border=True,
        height="stretch",
    )
    st.metric(
        "Equipos que cumplen (>=85%)",
        report["compliant_count"],
        border=True,
        height="stretch",
    )
    st.metric(
        "Equipos críticos (<60%)",
        report["critical_count"],
        border=True,
        height="stretch",
    )
    st.metric(
        "Sin backup para evaluar",
        report["missing_backup_count"],
        border=True,
        height="stretch",
    )

# 3. Tarjeta de exportacion ejecutiva a Excel (.xlsx)
with st.container(border=True):
    col_info, col_dl = st.columns([3, 1], vertical_alignment="center")
    with col_info:
        st.markdown("**:material/table_chart: Reporte ejecutivo multi-hoja en Excel (`.xlsx`)**")
        st.caption(
            "Incluye 4 hojas formateadas: `Resumen_Ejecutivo`, `Inventario_y_Salud`, "
            "`Cumplimiento_Hardening` y `Auditoria_Cambios`."
        )
    with col_dl:
        excel_bytes = build_executive_excel(
            devices=devices,
            backup_index=backup_index,
            audit_stats=cached_audit_stats(),
            audit_events=cached_query_audit_events(limit=250),
            compliance_report=report,
            reachability=st.session_state.get("last_reachability"),
            generated_by=actor,
        )
        fname = f"Reporte_Ejecutivo_NetAuto_{datetime.now().strftime('%Y%m%d_%H%M')}.xlsx"
        st.download_button(
            "Descargar Excel (.xlsx)",
            data=excel_bytes,
            file_name=fname,
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            type="primary",
            icon=":material/download:",
            width="stretch",
            key="comp_download_xlsx",
        )

# 4. Grafico ECharts + tabla resumen por equipo
dev_reports = report["devices"]
if dev_reports:
    col_chart, col_tbl = st.columns([2, 3])
    with col_chart:
        with st.container(border=True, height="stretch"):
            st.subheader("Porcentaje de hardening por switch", icon=":material/gpp_good:")
            chart_df = pd.DataFrame(
                [{"Equipo": r["device"], "Cumplimiento (%)": r["score_pct"]} for r in dev_reports]
            )
            st.echarts_chart(
                {
                    "tooltip": {"trigger": "axis", "axisPointer": {"type": "shadow"}},
                    "grid": {"left": "3%", "right": "10%", "top": 12, "bottom": 10, "containLabel": True},
                    "dataset": {"source": chart_df},
                    "xAxis": {"type": "value", "min": 0, "max": 100},
                    "yAxis": {"type": "category"},
                    "series": [
                        {
                            "type": "bar",
                            "encode": {"x": "Cumplimiento (%)", "y": "Equipo"},
                            "barMaxWidth": 26,
                            "label": {"show": True, "position": "right", "formatter": "{@[1]}%"},
                        }
                    ],
                },
                height=260,
                alt="Porcentaje de cumplimiento de hardening de 0 a 100 por cada equipo evaluado.",
            )

    with col_tbl:
        with st.container(border=True, height="stretch"):
            st.subheader("Resumen por equipo", icon=":material/fact_check:")
            summary_df = pd.DataFrame(
                [
                    {
                        "Equipo": r["device"],
                        "Host": r["host"],
                        "Protocolo": r["protocol"],
                        "Cumplimiento (%)": r["score_pct"],
                        "Aprobados": f"{r['passed_count']}/{r['total_rules']}",
                        "Calificación": r["grade"],
                    }
                    for r in dev_reports
                ]
            )
            st.dataframe(
                summary_df,
                hide_index=True,
                key="comp_summary_table",
                alt="Resumen de cumplimiento de hardening por equipo con porcentaje, controles aprobados y calificación.",
                column_config={
                    "Equipo": st.column_config.TextColumn("Equipo", pinned=True),
                    "Cumplimiento (%)": st.column_config.ProgressColumn(
                        "Cumplimiento",
                        min_value=0,
                        max_value=100,
                        format="%.1f%%",
                    ),
                },
            )

    # 5. Detalle de controles y remediacion sugerida por switch
    st.subheader("Detalle de controles y remediación", icon=":material/description:")
    for idx, r in enumerate(dev_reports):
        icon_name = (
            ":material/gpp_good:"
            if r["score_pct"] >= 85.0
            else (":material/gpp_bad:" if r["has_config"] else ":material/info:")
        )
        exp = st.expander(
            f"{r['device']} — {r['score_pct']:.1f}% ({r['grade']})",
            icon=icon_name,
            on_change="rerun",
        )
        if exp.open:
            with exp:
                if not r["has_config"]:
                    st.info(
                        "Sin backup disponible para evaluar. Ejecuta un backup en **Backups, diff y rollback** "
                        "o selecciona **Descargar running-config en vivo** arriba.",
                        icon=":material/info:",
                    )
                else:
                    chk_df = pd.DataFrame(
                        [
                            {
                                "Control": c["Control"],
                                "Severidad": c["Severidad"],
                                "Estado": c["Estado"],
                                "Evidencia": c["Evidencia"],
                                "Remediación": c["Remediación"],
                            }
                            for c in r["checks"]
                        ]
                    )
                    st.dataframe(
                        chk_df,
                        hide_index=True,
                        key=f"comp_checks_{idx}_{r['device']}",
                        alt=f"Matriz detallada de los 8 controles de hardening y remediaciones para {r['device']}.",
                    )
