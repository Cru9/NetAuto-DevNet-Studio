"""Backups concurrentes, visor historico con Diff unificado y rollback controlado de VLANs."""

from __future__ import annotations

import difflib
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from auth_rbac import has_permission, require_permission
from drivers import (
    build_rollback_plan,
    run_backups_concurrent,
    run_rollback_from_snapshot,
)
from ui_helpers import (
    cached_backup_index,
    cached_load_inventory,
    get_device_creds,
    get_session_actor,
    invalidate_operational_caches,
    read_backup_file,
    render_mode_strip,
)

render_mode_strip()
if not (has_permission("backup:read") or has_permission("backup:execute")):
    require_permission("backup:read", "acceder a backups y diffs")
st.caption(
    "Ejecuta backups en paralelo con retención automática (últimos 50 snapshots), compara "
    "versiones históricas y prepara rollbacks controlados de VLANs."
)

try:
    devices = cached_load_inventory()
except Exception as inv_err:
    st.error(f"Error cargando inventory.yaml: {inv_err}", title="Error de inventario")
    st.stop()

actor = get_session_actor()
device_by_name = {d["name"]: d for d in devices}

# ---------------------------------------------------------------------------
# 1. Ejecucion concurrente de backups
# ---------------------------------------------------------------------------
with st.container(border=True):
    st.subheader("Ejecutar backups en paralelo", icon=":material/backup:")
    col_sel, col_workers = st.columns([3, 1], vertical_alignment="bottom")
    bk_targets = col_sel.multiselect(
        "Equipos a respaldar",
        options=[d["name"] for d in devices],
        default=[d["name"] for d in devices],
        key="bk_targets",
    )
    max_workers = col_workers.number_input(
        "Hilos paralelos",
        min_value=1,
        max_value=10,
        value=min(5, max(1, len(devices))),
        step=1,
        key="bk_workers",
    )

    can_run_backups = has_permission("backup:execute")
    if not can_run_backups:
        st.caption(":material/lock: Se requiere el permiso `backup:execute` para iniciar nuevos backups.")
    if st.button(
        "Ejecutar backups",
        type="primary",
        icon=":material/play_arrow:",
        disabled=(not bk_targets) or (not can_run_backups),
        key="bk_run_btn",
    ):
        selected_devs = [d for d in devices if d["name"] in bk_targets]
        with st.status(
            f"Respaldando {len(selected_devs)} equipo(s) con hasta {int(max_workers)} hilos...",
            expanded=True,
        ) as status_box:
            results = run_backups_concurrent(
                selected_devs,
                creds_provider=get_device_creds,
                max_workers=int(max_workers),
                actor=actor,
            )
            ok_count = sum(1 for r in results if r["ok"])
            for r in results:
                icon = ":material/check_circle:" if r["ok"] else ":material/error:"
                st.write(f"{icon} **{r['device']}** ({r['protocol']}, {r['duration_ms']} ms): {r['message']}")
            status_box.update(
                label=f"Backups finalizados: {ok_count}/{len(results)} exitosos",
                state="complete" if ok_count == len(results) else "error",
            )
        st.session_state["last_backup_results"] = results
        invalidate_operational_caches()

    if st.session_state.get("last_backup_results"):
        last_res: list[dict[str, Any]] = st.session_state["last_backup_results"]
        bk_summary = pd.DataFrame(
            [
                {
                    "Equipo": r["device"],
                    "Protocolo": r["protocol"],
                    "Estado": "OK" if r["ok"] else "ERROR",
                    "Líneas cambiadas": r.get("changed_lines", 0),
                    "Duración (ms)": r.get("duration_ms", 0),
                    "Resumen": r["message"],
                }
                for r in last_res
            ]
        )
        st.dataframe(
            bk_summary,
            hide_index=True,
            key="bk_last_results_table",
            alt="Resultados del último lote de backups concurrentes por equipo y duración.",
            column_config={
                "Líneas cambiadas": st.column_config.NumberColumn("Líneas cambiadas", format="%d"),
                "Duración (ms)": st.column_config.NumberColumn("Duración (ms)", format="%d"),
            },
        )


# ---------------------------------------------------------------------------
# 2. Fragmento independiente: Visor historico, Diff y Rollback controlado
# ---------------------------------------------------------------------------
@st.fragment
def backup_history_and_rollback_panel() -> None:
    backup_index = cached_backup_index()
    bk_devices = sorted(backup_index.keys())

    with st.container(border=True):
        with st.container(horizontal=True, vertical_alignment="center"):
            st.subheader("Historial, diff visual y rollback controlado", icon=":material/difference:")
            if st.button("Refrescar historial", icon=":material/refresh:", key="bk_refresh_hist"):
                invalidate_operational_caches()
                st.rerun(scope="fragment")

        if not bk_devices:
            st.info(
                "Aún no hay backups guardados. Ejecuta un backup arriba para generar el primer snapshot.",
                icon=":material/info:",
            )
            return

        chosen_dev = st.selectbox("Equipo con historial", bk_devices, key="bk_hist_device")
        snapshots = backup_index.get(chosen_dev, [])
        if not snapshots:
            st.caption("No se encontraron archivos `.cfg` para este equipo.")
            return

        col_f1, col_f2 = st.columns(2)
        snap_new = col_f1.selectbox(
            "Versión reciente",
            options=snapshots,
            format_func=lambda s: f"{s['name']} ({s['modified']})",
            key="bk_snap_new",
        )
        snap_old = col_f2.selectbox(
            "Comparar contra versión anterior",
            options=snapshots,
            index=min(1, len(snapshots) - 1),
            format_func=lambda s: f"{s['name']} ({s['modified']})",
            key="bk_snap_old",
        )

        text_new = read_backup_file(snap_new["path"])
        text_old = read_backup_file(snap_old["path"])

        if snap_new["path"] != snap_old["path"]:
            diff_lines = list(
                difflib.unified_diff(
                    text_old.splitlines(),
                    text_new.splitlines(),
                    fromfile=snap_old["name"],
                    tofile=snap_new["name"],
                    lineterm="",
                )
            )
            if diff_lines:
                st.markdown("**Diferencias detectadas (`-` eliminado / `+` agregado)**")
                st.code("\n".join(diff_lines), language="diff")
            else:
                st.caption("Ambas versiones seleccionadas son idénticas.")
        else:
            st.caption("Selecciona dos versiones distintas para visualizar el diff unificado.")

        with st.container(horizontal=True):
            st.download_button(
                f"Descargar {snap_new['name']}",
                data=text_new,
                file_name=f"{chosen_dev}_{snap_new['name']}",
                mime="text/plain",
                icon=":material/download:",
                key="bk_download_new",
            )

        content_exp = st.expander(
            f"Ver contenido completo de {snap_new['name']}",
            icon=":material/code:",
            on_change="rerun",
        )
        if content_exp.open:
            with content_exp:
                st.code(text_new, language="text")

        # Seccion de rollback controlado basado en el snapshot historico seleccionado
        if chosen_dev in device_by_name and has_permission("rollback:execute"):
            rb_exp = st.expander(
                f"Rollback controlado de VLANs hacia {snap_old['name']}",
                icon=":material/restore:",
                on_change="rerun",
            )
            if rb_exp.open:
                with rb_exp:
                    dev_cfg = device_by_name[chosen_dev]
                    try:
                        plan = build_rollback_plan(dev_cfg, Path(snap_old["path"]))
                        st.caption(
                            f"VLANs detectadas en `{snap_old['name']}` ({len(plan['vlans'])} VLANs) "
                            f"listas para restaurar vía `{plan['artifact']['protocol']}`."
                        )
                        st.dataframe(
                            pd.DataFrame(plan["vlans"]),
                            hide_index=True,
                            key="bk_rollback_vlans_preview",
                            alt=f"VLANs extraídas del snapshot {snap_old['name']} para rollback controlado.",
                        )
                        lang = (
                            "json"
                            if plan["artifact"]["format"] == "json"
                            else ("xml" if plan["artifact"]["format"] == "xml" else "text")
                        )
                        st.code(plan["artifact"]["preview"], language=lang)

                        rb_save = st.toggle(
                            "Guardar configuración en startup/flash tras el rollback",
                            value=True,
                            key="bk_rb_save",
                        )
                        confirm_rb = st.checkbox(
                            f"Confirmo restaurar las VLANs de '{snap_old['name']}' en '{chosen_dev}'",
                            key="bk_rb_confirm",
                        )
                        if st.button(
                            "Ejecutar rollback controlado",
                            type="primary",
                            icon=":material/restore:",
                            disabled=not confirm_rb,
                            key="bk_rb_exec_btn",
                        ):
                            res = run_rollback_from_snapshot(
                                device=dev_cfg,
                                creds=get_device_creds(dev_cfg),
                                snapshot_path=Path(snap_old["path"]),
                                save_startup=rb_save,
                                actor=actor,
                            )
                            invalidate_operational_caches()
                            if res["ok"]:
                                st.success(res["message"], title="Rollback completado", icon=":material/check_circle:")
                                if res.get("diff"):
                                    st.code(res["diff"], language="diff")
                            else:
                                st.error(res["message"], title="Error durante rollback", icon=":material/error:")
                    except Exception as rb_err:
                        st.warning(f"No se pudo generar plan de rollback: {rb_err}", icon=":material/warning:")


backup_history_and_rollback_panel()
