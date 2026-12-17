"""Configuracion segura de puertos fisicos (Access/Trunk/Descripcion/Up-Down) con proteccion de uplinks."""

from __future__ import annotations

import streamlit as st
from pydantic import ValidationError

from auth_rbac import require_permission
from drivers import build_port_change_artifact, get_protocol_name, run_port_config
from models import PortConfigModel, is_potential_uplink
from ui_helpers import (
    cached_load_inventory,
    get_device_creds,
    get_session_actor,
    invalidate_operational_caches,
    render_mode_strip,
)

render_mode_strip()
require_permission("ports:configure", "configurar puertos físicos en los switches")
st.caption(
    "Configura puertos Access o Trunk, descripción, STP PortFast/Edged-Port y estado "
    "administrativo en Cisco SF300 y Huawei S5735 con backup previo, protección anti-caída de uplinks y diff post-cambio."
)

try:
    devices = cached_load_inventory()
except Exception as inv_err:
    st.error(f"Error cargando inventory.yaml: {inv_err}", title="Error de inventario")
    st.stop()

cli_devices = [d for d in devices if d["device_type"] in ("cisco_s300", "huawei")]
if not cli_devices:
    st.info(
        "No hay switches Cisco SF300 ni Huawei S5735 en el inventario para configurar puertos.",
        icon=":material/info:",
    )
    st.stop()

actor = get_session_actor()
dev_map = {d["name"]: d for d in cli_devices}

with st.container(border=True):
    st.subheader("1. Seleccionar equipo e interfaz", icon=":material/settings_ethernet:")
    c1, c2 = st.columns([2, 1], vertical_alignment="bottom")
    chosen_name = c1.selectbox(
        "Switch destino",
        options=list(dev_map.keys()),
        key="port_cfg_device",
    )
    target_dev = dev_map[chosen_name]
    dtype = target_dev["device_type"]
    proto = get_protocol_name(dtype, str(target_dev.get("transport", "ssh")))
    c2.caption(f"Host: `{target_dev['host']}` · `{proto}`")

    default_iface = "gi1/0/12" if dtype == "cisco_s300" else "GE0/0/12"
    p1, p2, p3 = st.columns([2, 1, 1], vertical_alignment="bottom")
    iface_name = p1.text_input(
        "Interfaz física",
        value=default_iface,
        placeholder="Ej. gi1/0/12 o GE0/0/12",
        max_chars=48,
        key="port_cfg_iface",
    )
    port_mode = p2.segmented_control(
        "Modo del puerto",
        options=["access", "trunk"],
        default="access",
        format_func=lambda m: "Access" if m == "access" else "Trunk",
        key="port_cfg_mode",
        width="stretch",
    ) or "access"
    admin_state = p3.segmented_control(
        "Estado administrativo",
        options=["up", "down"],
        default="up",
        format_func=lambda s: "Activo (Up)" if s == "up" else "Apagado (Down)",
        key="port_cfg_admin_state",
        width="stretch",
    ) or "up"

    description = st.text_input(
        "Descripción del puerto (opcional)",
        placeholder="Ej. PC_CONSULTORIO_04 o AP_PISO2",
        max_chars=64,
        key="port_cfg_desc",
    )

    if port_mode == "access":
        a1, a2 = st.columns([1, 2], vertical_alignment="bottom")
        access_vlan = a1.number_input(
            "VLAN Access",
            min_value=1,
            max_value=4094,
            value=100,
            step=1,
            key="port_cfg_access_vlan",
        )
        edge_port = a2.toggle(
            "Habilitar PortFast (SF300) / Edged-Port (Huawei)",
            value=True,
            key="port_cfg_edge",
        )
        trunk_vlans = "10,100,200"
        native_vlan = 1
    else:
        t1, t2 = st.columns([2, 1], vertical_alignment="bottom")
        trunk_vlans = t1.text_input(
            "VLANs permitidas en Trunk",
            value="10,100,200",
            placeholder="Ej. 10,100-110,200",
            key="port_cfg_trunk_vlans",
        )
        native_vlan = t2.number_input(
            "VLAN Nativa / PVID",
            min_value=1,
            max_value=4094,
            value=1,
            step=1,
            key="port_cfg_native_vlan",
        )
        access_vlan = 100
        edge_port = False

# Validacion Pydantic del Intent de puerto
port_model: PortConfigModel | None = None
try:
    port_model = PortConfigModel(
        interface=iface_name,
        mode=port_mode,  # type: ignore[arg-type]
        access_vlan=int(access_vlan),
        trunk_allowed_vlans=trunk_vlans,
        native_vlan=int(native_vlan),
        description=description,
        admin_state=admin_state,  # type: ignore[arg-type]
        edge_port=edge_port,
    )
except ValidationError as verr:
    errs = "\n".join(
        f"- **{e['loc'][0] if e['loc'] else 'puerto'}**: {e['msg']}" for e in verr.errors()
    )
    st.error(errs, title="Configuración de puerto inválida", icon=":material/error:")
    st.stop()

# Proteccion de uplinks / troncales criticos
uplink_risk = is_potential_uplink(port_model.interface, port_model.description)
if uplink_risk:
    st.warning(
        f"La interfaz **`{port_model.interface}`** (o su descripción) coincide con un posible "
        "**Uplink / Trunk crítico**. Modificar o apagar este puerto puede aislar el switch completo.",
        title="Protección de Uplink activada",
        icon=":material/warning:",
    )

# 2. Plan Dry-Run exacto
artifact = build_port_change_artifact(dtype, port_model)
with st.container(border=True):
    st.subheader("2. Plan Dry-Run de comandos", icon=":material/terminal:")
    st.caption(f"Equipo: **{target_dev['name']}** (`{target_dev['host']}`) · Plataforma: `{dtype}`")
    st.code(artifact["preview"], language="text")

    o1, o2 = st.columns(2)
    opt_backup = o1.toggle("Backup previo obligatorio", value=True, key="port_cfg_backup")
    opt_save = o2.toggle("Guardar en startup/flash", value=True, key="port_cfg_save")

    confirm_std = st.checkbox(
        f"Confirmo que revisé los comandos y autorizo modificar `{port_model.interface}` en **{target_dev['name']}**.",
        key="port_cfg_confirm",
    )
    confirm_uplink = True
    if uplink_risk:
        confirm_uplink = st.checkbox(
            f"DOBLE CONFIRMACIÓN: entiendo que `{port_model.interface}` podría ser un uplink crítico y asumo el impacto.",
            key="port_cfg_confirm_uplink",
        )

    if st.button(
        "Aplicar configuración de puerto",
        type="primary",
        icon=":material/play_arrow:",
        disabled=not (confirm_std and confirm_uplink),
        key="port_cfg_apply_btn",
    ):
        with st.status(
            f"Configurando {port_model.interface} en {target_dev['name']}...",
            expanded=True,
        ) as status_box:
            res = run_port_config(
                device=target_dev,
                creds=get_device_creds(target_dev),
                port_cfg=port_model,
                take_backup=opt_backup,
                save_startup=opt_save,
                actor=actor,
            )
            st.session_state["last_port_config_result"] = res
            invalidate_operational_caches()
            if res["ok"]:
                st.write(f":material/check_circle: {res['message']}")
                status_box.update(label="Puerto configurado correctamente", state="complete")
            else:
                st.write(f":material/error: {res['message']}")
                status_box.update(label="Error al configurar puerto", state="error")

if st.session_state.get("last_port_config_result"):
    last_res = st.session_state["last_port_config_result"]
    with st.container(border=True):
        st.subheader("Resultado del último cambio de puerto", icon=":material/difference:")
        if last_res["ok"]:
            st.success(last_res["message"], icon=":material/check_circle:")
            st.caption(
                f"Backup previo: `{last_res.get('backup_file') or 'omitido'}` · "
                f"Snapshot posterior: `{last_res.get('post_backup_file') or 'N/A'}` · "
                f"Duración: {last_res.get('duration_ms', 0)} ms"
            )
            if last_res.get("diff"):
                st.code(last_res["diff"], language="diff")
        else:
            st.error(last_res["message"], icon=":material/error:")
