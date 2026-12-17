"""Gestion profesional del inventario multivendor: SSH/Telnet, sondeo, detalle lateral e importacion CSV/Excel."""

from __future__ import annotations

from typing import Any

import pandas as pd
import streamlit as st
from pydantic import ValidationError

from audit_logger import log_event
from auth_rbac import has_permission, require_permission
from drivers import get_protocol_name, probe_inventory_concurrent
from models import (
    DEVICE_TYPE_LABELS,
    TRANSPORT_LABELS,
    DeviceModel,
    default_port_for,
)
from net_utils import (
    build_inventory_csv_template,
    parse_inventory_upload,
    save_inventory,
    validate_bulk_inventory_rows,
)
from ui_helpers import (
    cached_audit_stats,
    cached_backup_index,
    cached_load_inventory,
    get_session_actor,
    invalidate_inventory_cache,
    invalidate_operational_caches,
    render_mode_strip,
)

render_mode_strip()
require_permission("inventory:read", "consultar el inventario de equipos")
st.caption(
    "Administra `inventory.yaml` con validación Pydantic, soporte SSH y Telnet (legado), "
    "sondeo de conectividad e importación masiva desde CSV o Excel (`.xlsx`)."
)

try:
    devices = cached_load_inventory()
except Exception as inv_err:
    st.error(f"Error cargando inventory.yaml: {inv_err}", title="Error de inventario")
    st.stop()

actor = get_session_actor()


@st.dialog("Detalle del equipo", position="right")
def show_device_drawer(device: dict[str, Any], all_devices: list[dict[str, Any]]) -> None:
    stats = cached_audit_stats()
    bk_index = cached_backup_index()
    dev_name = device["name"]
    dev_transport = str(device.get("transport", "ssh")).lower()
    dev_events = stats["latest_per_device"].get(dev_name, {})
    dev_backups = bk_index.get(dev_name, [])

    st.subheader(dev_name, icon=":material/router:")
    if dev_transport == "telnet":
        st.warning(
            "Este equipo usa **Telnet (puerto 23)** sin cifrado. Las credenciales y comandos viajan en texto plano; "
            "migra a SSH en cuanto el switch lo soporte.",
            title="Transporte sin cifrar",
            icon=":material/warning:",
        )

    st.table(
        {
            "Host / IP": f"`{device['host']}`",
            "Plataforma": DEVICE_TYPE_LABELS.get(device["device_type"], device["device_type"]),
            "Transporte": TRANSPORT_LABELS.get(dev_transport, dev_transport.upper()),
            "Protocolo efectivo": get_protocol_name(device["device_type"], dev_transport),
            "Puerto": str(device.get("port", default_port_for(device["device_type"], dev_transport))),
            "Grupo / Sitio": f"{device.get('group', '-')} / {device.get('site', '-')}",
            "Prefijo .env / secrets": f"`{device.get('cred_prefix', 'NET')}`",
            "Verificar TLS": "Sí" if device.get("verify_ssl", True) else "No",
            "Verificar hostkey SSH": "Sí" if device.get("hostkey_verify", False) else "No",
            "Snapshots guardados": str(len(dev_backups)),
        },
        border="horizontal",
        alt=f"Propiedades técnicas y estado de conexión del equipo {dev_name}.",
    )

    if dev_events:
        st.markdown("**Últimos eventos registrados**")
        for act, ev in dev_events.items():
            st.caption(f"- **{act}**: {ev['status']} ({ev['timestamp'][:19]}) — {ev['message']}")

    if has_permission("inventory:write"):
        with st.container(border=True):
            st.markdown("**Zona de eliminación**")
            confirm = st.checkbox(
                f"Confirmo eliminar '{dev_name}' del inventario",
                key=f"confirm_del_{dev_name}",
            )
            if st.button(
                "Eliminar equipo",
                icon=":material/delete:",
                disabled=not confirm,
                width="stretch",
                key=f"exec_del_{dev_name}",
            ):
                updated = [d for d in all_devices if d["name"] != dev_name]
                save_inventory(updated)
                log_event(
                    action="inventory_delete",
                    device=dev_name,
                    device_type=device["device_type"],
                    protocol=get_protocol_name(device["device_type"], dev_transport),
                    status="OK",
                    message=f"Equipo '{dev_name}' eliminado del inventario",
                    actor=actor,
                )
                invalidate_inventory_cache()
                invalidate_operational_caches()
                st.toast(f"Equipo '{dev_name}' eliminado del inventario.", icon=":material/check_circle:")
                st.rerun()
    else:
        st.caption("Solo usuarios con permiso `inventory:write` pueden eliminar equipos.")


# KPIs de inventario
telnet_devices = [d for d in devices if str(d.get("transport", "ssh")).lower() == "telnet"]
with st.grid(4):
    st.metric("Total de equipos", len(devices), border=True, height="stretch")
    st.metric(
        "Cisco SF300",
        sum(1 for d in devices if d["device_type"] == "cisco_s300"),
        border=True,
        height="stretch",
    )
    st.metric(
        "Huawei S5735",
        sum(1 for d in devices if d["device_type"] == "huawei"),
        border=True,
        height="stretch",
    )
    st.metric(
        "Conexión Telnet (legado)",
        len(telnet_devices),
        border=True,
        height="stretch",
    )

if telnet_devices:
    st.warning(
        f"Hay **{len(telnet_devices)}** equipo(s) usando **Telnet sin cifrar** "
        f"({', '.join(d['name'] for d in telnet_devices[:5])}). Úsalo solo en redes de gestión aisladas.",
        title="Aviso de seguridad: Telnet activo",
        icon=":material/warning:",
    )

# Barra de filtros y sondeo rapido
all_sites = sorted({d.get("site", "principal") for d in devices}) if devices else []
all_types = list(DEVICE_TYPE_LABELS.keys())

with st.container(horizontal=True, vertical_alignment="bottom"):
    search_term = st.text_input(
        "Buscar equipo o IP",
        type="search",
        live="250ms",
        placeholder="Ej. sf300, 192.168.10...",
        key="inv_search",
    )
    selected_site = st.selectbox(
        "Filtrar por sitio",
        options=["Todos", *all_sites],
        key="inv_site_filter",
    )
    selected_transport = st.selectbox(
        "Transporte",
        options=["Todos", "ssh", "telnet", "https", "netconf"],
        format_func=lambda t: "Todos" if t == "Todos" else t.upper(),
        key="inv_transport_filter",
    )
    if st.button(
        "Sondear conectividad",
        icon=":material/network_ping:",
        disabled=not devices,
        key="inv_probe_btn",
    ):
        with st.spinner("Sondeando conectividad TCP de equipos..."):
            st.session_state["last_reachability"] = probe_inventory_concurrent(
                devices, timeout=1.5, max_workers=12
            )

selected_types = st.pills(
    "Filtrar por plataforma",
    options=all_types,
    format_func=lambda k: DEVICE_TYPE_LABELS[k].split(" (")[0],
    selection_mode="multi",
    key="inv_type_filter",
)

filtered_devices = [
    d
    for d in devices
    if (not search_term or search_term.lower() in f"{d['name']} {d['host']} {d.get('group', '')}".lower())
    and (selected_site == "Todos" or d.get("site", "") == selected_site)
    and (selected_transport == "Todos" or str(d.get("transport", "ssh")).lower() == selected_transport)
    and (not selected_types or d["device_type"] in selected_types)
]

probe_map = {r["device"]: r for r in st.session_state.get("last_reachability", [])}

st.subheader(f"Equipos registrados ({len(filtered_devices)} de {len(devices)})")
if filtered_devices:
    inv_rows = []
    for d in filtered_devices:
        tr = str(d.get("transport", "ssh")).lower()
        pr = probe_map.get(d["name"])
        reach = (
            f"ONLINE ({pr['latency_ms']} ms)"
            if pr and pr["online"]
            else ("OFFLINE" if pr else "Sin sondeo")
        )
        inv_rows.append(
            {
                "Nombre": d["name"],
                "Host / IP": d["host"],
                "Plataforma": DEVICE_TYPE_LABELS.get(d["device_type"], d["device_type"]),
                "Transporte": "TELNET (sin cifrar)" if tr == "telnet" else tr.upper(),
                "Puerto": int(d.get("port", default_port_for(d["device_type"], tr))),
                "Conectividad": reach,
                "Grupo": d.get("group", ""),
                "Sitio": d.get("site", ""),
                "Prefijo": d.get("cred_prefix", "NET"),
                "Acciones": ":material/visibility: Inspeccionar",
            }
        )
    st.dataframe(
        pd.DataFrame(inv_rows),
        hide_index=True,
        key="inv_table",
        alt="Listado filtrado de equipos de red con plataforma, transporte SSH o Telnet, puerto y conectividad.",
        column_config={
            "Nombre": st.column_config.TextColumn("Nombre", pinned=True),
            "Puerto": st.column_config.NumberColumn("Puerto", format="%d"),
            "Acciones": st.column_config.ButtonColumn(
                "Detalle",
                key="inv_row_action",
                type="secondary",
            ),
        },
    )

    row_click = st.session_state.get("inv_row_action")
    if row_click is not None:
        clicked_idx = int(row_click["row"])
        if 0 <= clicked_idx < len(filtered_devices):
            show_device_drawer(filtered_devices[clicked_idx], devices)
else:
    st.info("Ningún equipo coincide con los filtros activos.", icon=":material/search:")

# ---------------------------------------------------------------------------
# Alta individual y carga masiva (solo permiso inventory:write)
# ---------------------------------------------------------------------------
if has_permission("inventory:write"):
    add_exp = st.expander(
        "Agregar nuevo equipo (SSH / Telnet / RESTCONF / NETCONF)",
        icon=":material/add:",
        on_change="rerun",
    )
    if add_exp.open:
        with add_exp:
            sel1, sel2 = st.columns(2)
            new_type = sel1.selectbox(
                "Plataforma del equipo",
                options=list(DEVICE_TYPE_LABELS.keys()),
                format_func=lambda k: DEVICE_TYPE_LABELS[k],
                key="add_dev_type_select",
            )
            if new_type in ("cisco_s300", "huawei"):
                allowed_transports = ["ssh", "telnet"]
            elif new_type == "iosxe_restconf":
                allowed_transports = ["https"]
            else:
                allowed_transports = ["netconf", "ssh"]

            new_transport = sel2.selectbox(
                "Tipo de conexión (transporte)",
                options=allowed_transports,
                format_func=lambda t: TRANSPORT_LABELS.get(t, t.upper()),
                key="add_dev_transport_select",
            )
            if new_transport == "telnet":
                st.warning(
                    "Telnet transmite usuarios, contraseñas y configuración sin cifrar. "
                    "Asegúrate de usarlo únicamente en una VLAN de gestión privada.",
                    title="Conexión Telnet seleccionada",
                    icon=":material/warning:",
                )

            default_port = default_port_for(new_type, new_transport)
            default_prefix = "CISCO" if ("cisco" in new_type or "iosxe" in new_type) else "HUAWEI"

            with st.form("add_device_form", clear_on_submit=True):
                fc1, fc2 = st.columns(2)
                new_name = fc1.text_input(
                    "Nombre del equipo",
                    placeholder="sw-piso2-sf300-02",
                    max_chars=64,
                )
                new_host = fc2.text_input(
                    "Dirección IP o FQDN",
                    placeholder="192.168.10.12",
                    max_chars=255,
                )
                new_port = fc1.number_input(
                    "Puerto",
                    min_value=1,
                    max_value=65535,
                    value=default_port,
                    step=1,
                )
                new_prefix = fc2.text_input(
                    "Prefijo de credenciales (.env / secrets)",
                    value=default_prefix,
                    max_chars=32,
                )
                new_group = fc1.text_input("Grupo", value="acceso", max_chars=32)
                new_site = fc2.text_input("Sitio", value="oficina", max_chars=32)

                sec1, sec2 = st.columns(2)
                new_verify_ssl = sec1.checkbox(
                    "Verificar certificado TLS (RESTCONF)",
                    value=True,
                )
                new_hostkey_verify = sec2.checkbox(
                    "Verificar clave de host SSH (NETCONF)",
                    value=False,
                )

                submitted = st.form_submit_button(
                    "Validar y guardar equipo",
                    type="primary",
                    icon=":material/save:",
                )
                if submitted:
                    try:
                        validated = DeviceModel(
                            name=new_name,
                            host=new_host,
                            device_type=new_type,  # type: ignore[arg-type]
                            transport=new_transport,  # type: ignore[arg-type]
                            group=new_group,
                            site=new_site,
                            port=int(new_port),
                            cred_prefix=new_prefix,
                            verify_ssl=new_verify_ssl,
                            hostkey_verify=new_hostkey_verify,
                        )
                        if any(d["name"] == validated.name for d in devices):
                            st.error(
                                f"Ya existe un equipo llamado '{validated.name}' en el inventario.",
                                title="Equipo duplicado",
                            )
                        else:
                            devices_copy = [*devices, validated.model_dump()]
                            save_inventory(devices_copy)
                            log_event(
                                action="inventory_add",
                                device=validated.name,
                                device_type=validated.device_type,
                                protocol=get_protocol_name(validated.device_type, validated.transport),
                                status="OK",
                                message=f"Equipo agregado ({validated.host}:{validated.port}, {validated.transport})",
                                actor=actor,
                            )
                            invalidate_inventory_cache()
                            invalidate_operational_caches()
                            st.toast(
                                f"Equipo '{validated.name}' validado y guardado.",
                                icon=":material/check_circle:",
                            )
                            st.rerun()
                    except ValidationError as verr:
                        details = "\n".join(
                            f"- **{err['loc'][0] if err['loc'] else 'esquema'}**: {err['msg']}"
                            for err in verr.errors()
                        )
                        st.error(details, title="Error de validación de esquema")

    # Importacion masiva desde CSV / Excel (.xlsx)
    bulk_exp = st.expander(
        "Importación masiva de inventario (CSV / Excel .xlsx)",
        icon=":material/upload_file:",
        on_change="rerun",
    )
    if bulk_exp.open:
        with bulk_exp:
            st.caption(
                "Sube un archivo `.csv` o `.xlsx` con columnas: `name`, `host`, `device_type` "
                "(`cisco_s300`, `huawei`, `iosxe_restconf`, `iosxe_netconf`), `transport` (`ssh`, `telnet`, `https`, `netconf`), "
                "`port`, `group`, `site`, `cred_prefix`, `verify_ssl`."
            )
            with st.container(horizontal=True, vertical_alignment="center"):
                st.download_button(
                    "Descargar plantilla CSV",
                    data=build_inventory_csv_template(),
                    file_name="plantilla_inventario.csv",
                    mime="text/csv",
                    icon=":material/download:",
                    key="inv_download_template_csv",
                )
                dup_policy = st.segmented_control(
                    "Equipos duplicados",
                    options=["Omitir existentes", "Actualizar existentes"],
                    default="Omitir existentes",
                    key="inv_bulk_dup_policy",
                )

            uploaded = st.file_uploader(
                "Seleccionar archivo CSV o Excel (.xlsx)",
                type=["csv", "xlsx"],
                key="inv_bulk_uploader",
            )
            if uploaded is not None:
                try:
                    raw_rows = parse_inventory_upload(uploaded.name, uploaded.getvalue())
                    if not raw_rows:
                        st.warning("El archivo no contiene filas de equipos para importar.", icon=":material/warning:")
                    else:
                        policy = "update" if dup_policy == "Actualizar existentes" else "skip"
                        report = validate_bulk_inventory_rows(
                            raw_rows, devices, duplicate_policy=policy
                        )
                        with st.container(horizontal=True):
                            st.badge(f"Nuevos: {report['new_count']}", color="green")
                            st.badge(f"Actualizar: {report['update_count']}", color="blue")
                            st.badge(f"Omitidos: {report['skip_count']}", color="gray")
                            st.badge(
                                f"Errores: {report['error_count']}",
                                color="red" if report["error_count"] else "gray",
                            )

                        st.dataframe(
                            pd.DataFrame(report["preview_rows"]),
                            hide_index=True,
                            key="inv_bulk_preview_table",
                            alt="Vista previa de validación Pydantic fila por fila antes de importar el inventario.",
                            column_config={
                                "Fila": st.column_config.NumberColumn("Fila", format="%d"),
                                "Puerto": st.column_config.NumberColumn("Puerto", format="%d"),
                            },
                        )

                        applicable = len(report["valid_to_apply"])
                        if st.button(
                            f"Confirmar e importar {applicable} equipo(s) válido(s)",
                            type="primary",
                            icon=":material/upload_file:",
                            disabled=applicable == 0,
                            key="inv_bulk_commit_btn",
                        ):
                            save_inventory(report["merged_devices"])
                            log_event(
                                action="inventory_bulk_import",
                                device="inventory",
                                device_type="noc",
                                protocol="CSV/XLSX",
                                status="OK",
                                message=(
                                    f"Importación masiva ({uploaded.name}): {report['new_count']} nuevos, "
                                    f"{report['update_count']} actualizados, {report['skip_count']} omitidos, "
                                    f"{report['error_count']} errores"
                                ),
                                actor=actor,
                            )
                            invalidate_inventory_cache()
                            invalidate_operational_caches()
                            st.toast(
                                f"Importación completada: {applicable} equipo(s) aplicados.",
                                icon=":material/check_circle:",
                            )
                            st.rerun()
                except Exception as parse_err:
                    st.error(
                        f"No se pudo procesar el archivo: {parse_err}",
                        title="Error al leer archivo",
                        icon=":material/error:",
                    )
else:
    st.caption(
        ":material/lock: Modo lectura de inventario: se requiere el permiso `inventory:write` para agregar o importar equipos."
    )
