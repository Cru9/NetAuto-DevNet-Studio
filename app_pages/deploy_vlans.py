"""Despliegue declarativo de VLANs: Intent -> Validacion -> Plan Dry-Run -> Canary -> Post-Diff."""

from __future__ import annotations

import json
from typing import Any

import pandas as pd
import streamlit as st
from pydantic import ValidationError

from auth_rbac import require_permission
from drivers import (
    build_change_artifact,
    build_netconf_vlan_payload,
    build_restconf_vlan_payload,
    run_vlan_deploy,
)
from models import VlanIntent
from net_utils import save_vlans_list
from notifier import load_automation_config, send_telegram_alert
from ui_helpers import (
    cached_load_inventory,
    cached_load_vlans,
    get_device_creds,
    get_session_actor,
    invalidate_operational_caches,
    invalidate_vlans_cache,
    render_mode_strip,
)

render_mode_strip()
require_permission("deploy:execute", "desplegar cambios de VLANs en la red")
st.caption(
    "Edita el Intent de VLANs (Source of Truth). Se valida con reglas estrictas estilo YANG "
    "y se traduce automáticamente a CLI, RESTCONF y NETCONF con verificación real post-cambio."
)

try:
    devices = cached_load_inventory()
except Exception as inv_err:
    st.error(f"Error cargando inventory.yaml: {inv_err}", title="Error de inventario")
    st.stop()

actor = get_session_actor()

# ---------------------------------------------------------------------------
# 1. Source of Truth (Intent editable)
# ---------------------------------------------------------------------------
with st.container(border=True):
    st.subheader("1. Intent declarativo de VLANs", icon=":material/code:")
    if "vlans_df" not in st.session_state:
        st.session_state["vlans_df"] = pd.DataFrame(cached_load_vlans())

    edited_df = st.data_editor(
        st.session_state["vlans_df"],
        num_rows="dynamic",
        key="vlan_editor",
        alt="Tabla editable de VLANs (ID y nombre) que conforma el Intent de red.",
        column_config={
            "id": st.column_config.NumberColumn(
                "VLAN ID (2..4094)",
                min_value=2,
                max_value=4094,
                step=1,
                required=True,
            ),
            "name": st.column_config.TextColumn(
                "Nombre (sin espacios)",
                max_chars=32,
                required=True,
            ),
        },
    )

    intent_obj: VlanIntent | None = None
    validation_errors: list[str] = []
    try:
        clean_rows = edited_df.dropna(how="all").to_dict(orient="records")
        parsed_rows = [{"id": int(r["id"]), "name": str(r["name"])} for r in clean_rows]
        intent_obj = VlanIntent(vlans=parsed_rows)
    except ValidationError as verr:
        for err in verr.errors():
            loc = " -> ".join(str(x) for x in err["loc"])
            validation_errors.append(f"{loc}: {err['msg']}")
    except Exception as exc:
        validation_errors.append(str(exc))

    col_val, col_save = st.columns([3, 1], vertical_alignment="center")
    with col_val:
        if intent_obj is not None:
            st.success(
                f"Esquema válido (estilo YANG): {len(intent_obj.vlans)} VLAN(s) listas para traducir.",
                icon=":material/check_circle:",
            )
        else:
            st.error(
                "\n".join(f"- {msg}" for msg in validation_errors),
                title="Validación de esquema bloqueada",
                icon=":material/error:",
            )
    with col_save:
        if st.button(
            "Guardar en vlans.yaml",
            icon=":material/save:",
            disabled=intent_obj is None,
            width="stretch",
            key="save_vlans_yaml_btn",
        ):
            assert intent_obj is not None
            dumped = [v.model_dump() for v in intent_obj.vlans]
            save_vlans_list(dumped)
            invalidate_vlans_cache()
            st.session_state["vlans_df"] = pd.DataFrame(dumped)
            st.toast("config_vars/vlans.yaml guardado de forma atómica.", icon=":material/check_circle:")

if intent_obj is None:
    st.stop()

# ---------------------------------------------------------------------------
# 2. Traduccion multivendor (tabs dinamicos con on_change="rerun")
# ---------------------------------------------------------------------------
with st.container(border=True):
    st.subheader("2. Traducción automática multivendor", icon=":material/terminal:")
    t_json, t_sf300, t_hw, t_rest, t_netconf = st.tabs(
        [
            "Intent (JSON)",
            "Cisco SF300 (CLI)",
            "Huawei S5735 (CLI)",
            "RESTCONF (JSON)",
            "NETCONF (XML)",
        ],
        on_change="rerun",
        key="deploy_translation_tabs",
    )
    if t_json.open:
        with t_json:
            st.code(json.dumps(intent_obj.model_dump(), indent=2, ensure_ascii=False), language="json")
    if t_sf300.open:
        with t_sf300:
            st.code(build_change_artifact("cisco_s300", intent_obj)["preview"], language="text")
    if t_hw.open:
        with t_hw:
            st.code(build_change_artifact("huawei", intent_obj)["preview"], language="text")
    if t_rest.open:
        with t_rest:
            st.caption("PATCH https://<router>:443/restconf/data/Cisco-IOS-XE-native:native/vlan")
            st.code(
                json.dumps(build_restconf_vlan_payload(intent_obj), indent=2, ensure_ascii=False),
                language="json",
            )
    if t_netconf.open:
        with t_netconf:
            st.caption("RPC <edit-config> candidate -> <validate/> -> <commit confirmed/> -> verificación -> <commit/>")
            st.code(build_netconf_vlan_payload(intent_obj), language="xml")

# ---------------------------------------------------------------------------
# 3. Despliegue controlado (Canary + Backup + Fail-Fast + Post-Diff)
# ---------------------------------------------------------------------------
with st.container(border=True):
    st.subheader("3. Despliegue controlado (Canary + Backup + Fail-Fast)", icon=":material/rocket_launch:")
    dev_names = [d["name"] for d in devices]
    selected_names = st.multiselect(
        "Equipos destino (recomendado: iniciar con 1 equipo como Canary)",
        options=dev_names,
        default=dev_names[:1],
        key="deploy_target_devices",
    )

    c1, c2, c3, c4 = st.columns(4, vertical_alignment="bottom")
    opt_backup = c1.toggle("Backup previo obligatorio", value=True, key="deploy_opt_backup")
    opt_fail_fast = c2.toggle("Fail-Fast (detener si falla 1)", value=True, key="deploy_opt_failfast")
    opt_save = c3.toggle(
        "Guardar en startup/flash",
        value=True,
        key="deploy_opt_save",
        help="Desactívalo para probar solo en RAM y poder revertir reiniciando.",
    )
    opt_timeout = c4.number_input(
        "Confirmed-commit (s)",
        min_value=30,
        max_value=300,
        value=60,
        key="deploy_opt_timeout",
        help="Aplica a equipos NETCONF: rollback automático si falla la verificación intermedia.",
    )

    target_devices = [d for d in devices if d["name"] in selected_names]

    if target_devices:
        dry_exp = st.expander(
            f"Ver plan Dry-Run por equipo ({len(target_devices)} seleccionado/s)",
            expanded=False,
            icon=":material/visibility:",
            on_change="rerun",
        )
        if dry_exp.open:
            with dry_exp:
                for dev in target_devices:
                    art = build_change_artifact(dev["device_type"], intent_obj)
                    st.markdown(f"**{dev['name']}** — `{art['protocol']}` (`{dev['host']}`)")
                    lang = "json" if art["format"] == "json" else ("xml" if art["format"] == "xml" else "text")
                    st.code(art["preview"], language=lang)

    confirm_prod = st.checkbox(
        "Confirmo que revisé el plan Dry-Run y autorizo aplicar cambios en los equipos seleccionados.",
        key="deploy_confirm_prod",
    )
    can_apply = bool(target_devices) and confirm_prod

    if st.button(
        "Aplicar cambios en equipos",
        type="primary",
        icon=":material/play_arrow:",
        disabled=not can_apply,
        key="deploy_execute_btn",
    ):
        run_results: list[dict[str, Any]] = []
        aborted = False
        with st.status("Ejecutando despliegue controlado...", expanded=True) as status_box:
            for idx, dev in enumerate(target_devices, start=1):
                st.write(f"Procesando **{dev['name']}** ({idx}/{len(target_devices)})...")
                creds = get_device_creds(dev)
                res = run_vlan_deploy(
                    device=dev,
                    creds=creds,
                    intent=intent_obj,
                    take_backup=opt_backup,
                    save_startup=opt_save,
                    confirm_timeout=int(opt_timeout),
                    actor=actor,
                )
                run_results.append(res)
                if res["ok"]:
                    st.write(f":material/check_circle: **{res['device']}**: {res['message']}")
                else:
                    st.write(f":material/error: **{res['device']}**: {res['message']}")
                    if opt_fail_fast and idx < len(target_devices):
                        aborted = True
                        st.warning(
                            "Fail-Fast activado: se detuvo el despliegue para proteger los equipos restantes.",
                            icon=":material/warning:",
                        )
                        break

            all_ok = all(r["ok"] for r in run_results) and not aborted
            status_box.update(
                label="Despliegue completado correctamente" if all_ok else "Despliegue finalizado con alertas",
                state="complete" if all_ok else "error",
            )

        st.session_state["last_deploy_results"] = run_results
        tg_cfg = load_automation_config()["telegram"]
        if tg_cfg.get("enabled") and tg_cfg.get("alert_on_deploy", True):
            ok_n = sum(1 for r in run_results if r["ok"])
            summary_lines = [
                f"Operador: {actor}",
                f"Resultado: {ok_n}/{len(run_results)} equipos OK",
                *(f"• {r['device']}: {'OK' if r['ok'] else 'ERROR'} — {r['message'][:120]}" for r in run_results),
            ]
            send_telegram_alert(
                "\n".join(summary_lines),
                title="Despliegue de VLANs ejecutado",
                level="success" if ok_n == len(run_results) else "warning",
                actor=actor,
            )
        invalidate_operational_caches()

# ---------------------------------------------------------------------------
# 4. Resultados persistentes y Diff real post-cambio
# ---------------------------------------------------------------------------
if st.session_state.get("last_deploy_results"):
    results = st.session_state["last_deploy_results"]
    st.subheader("Resultados del último despliegue", icon=":material/difference:")
    summary_df = pd.DataFrame(
        [
            {
                "Equipo": r["device"],
                "Protocolo": r["protocol"],
                "Estado": "OK" if r["ok"] else "ERROR",
                "Líneas cambiadas": r.get("changed_lines", 0),
                "Duración (ms)": r.get("duration_ms", 0),
                "Detalle": r["message"],
            }
            for r in results
        ]
    )
    st.dataframe(
        summary_df,
        hide_index=True,
        key="deploy_results_table",
        alt="Resumen de resultados del último despliegue de VLANs por equipo, estado y duración.",
        column_config={
            "Líneas cambiadas": st.column_config.NumberColumn("Líneas cambiadas", format="%d"),
            "Duración (ms)": st.column_config.NumberColumn("Duración (ms)", format="%d"),
        },
    )

    for idx, r in enumerate(results):
        label = f"{r['device']} — {'OK' if r['ok'] else 'ERROR'} ({r.get('changed_lines', 0)} líneas en diff)"
        res_exp = st.expander(label, icon=":material/difference:", on_change="rerun")
        if res_exp.open:
            with res_exp:
                if not r["ok"]:
                    st.error(r["message"], icon=":material/error:")
                else:
                    st.caption(
                        f"Backup previo: `{r.get('backup_file') or 'omitido'}` · "
                        f"Snapshot posterior: `{r.get('post_backup_file') or 'N/A'}`"
                    )
                    if r.get("diff"):
                        st.markdown("**Diff real post-cambio (`-` anterior / `+` actual)**")
                        st.code(r["diff"], language="diff")
                    else:
                        st.caption("No se registraron diferencias de texto respecto al backup previo.")
                    if r.get("verified_vlans"):
                        st.markdown("**VLANs verificadas en el equipo**")
                        st.dataframe(
                            pd.DataFrame(r["verified_vlans"]),
                            hide_index=True,
                            key=f"deploy_verified_vlans_{idx}_{r['device']}",
                            alt=f"VLANs verificadas en el equipo {r['device']} después del despliegue.",
                        )
