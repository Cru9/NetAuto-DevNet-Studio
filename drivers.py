"""Motor multiprotocolo de produccion: Netmiko (SF300 + Huawei S5735), RESTCONF (JSON) y NETCONF (XML)."""

from __future__ import annotations

import difflib
import json
import re
import socket
import time
import warnings
import xml.etree.ElementTree as ET
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any
from xml.dom import minidom

import requests
import urllib3
from netmiko import ConnectHandler

from audit_logger import log_event
from models import (
    PortConfigModel,
    RestconfRequestModel,
    VlanIntent,
    VlanItem,
    default_port_for,
    format_mac_colon,
    normalize_mac_query,
)
from net_utils import (
    BACKUPS_DIR,
    VENDOR_COMMANDS,
    atomic_write_text,
    build_netmiko_params,
    prune_device_backups,
    render_template,
    retry_transient,
    safe_save_config,
)


def get_protocol_name(device_type: str, transport: str = "ssh") -> str:
    clean_t = str(transport or "ssh").strip().lower()
    if device_type in ("cisco_s300", "huawei"):
        if clean_t == "telnet":
            return "Telnet / Netmiko (sin cifrar)"
        return "SSH / Netmiko"
    if device_type == "iosxe_restconf":
        return "HTTPS / RESTCONF (YANG + JSON)"
    if device_type == "iosxe_netconf":
        return "SSH:830 / NETCONF (YANG + XML)"
    return "Desconocido"


def build_restconf_vlan_payload(intent: VlanIntent) -> dict[str, Any]:
    """Genera el payload JSON basado en el modelo YANG Cisco-IOS-XE-vlan."""
    return {
        "Cisco-IOS-XE-vlan:vlan-list": [
            {"id": v.id, "name": v.name} for v in intent.vlans
        ]
    }


def build_netconf_vlan_payload(intent: VlanIntent) -> str:
    """Genera el payload XML bien formado y escapado basado en Cisco-IOS-XE-native / vlan."""
    config_el = ET.Element("config", xmlns="urn:ietf:params:xml:ns:netconf:base:1.0")
    native_el = ET.SubElement(
        config_el, "native", xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"
    )
    vlan_el = ET.SubElement(native_el, "vlan")
    for v in intent.vlans:
        item_el = ET.SubElement(
            vlan_el, "vlan-list", xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-vlan"
        )
        id_el = ET.SubElement(item_el, "id")
        id_el.text = str(v.id)
        name_el = ET.SubElement(item_el, "name")
        name_el.text = v.name

    raw_xml = ET.tostring(config_el, encoding="unicode")
    pretty = minidom.parseString(raw_xml).toprettyxml(indent="  ")
    lines = [line for line in pretty.splitlines() if not line.strip().startswith("<?xml")]
    return "\n".join(lines).strip()


def build_change_artifact(device_type: str, intent: VlanIntent) -> dict[str, Any]:
    """Traduce un mismo Intent validado al formato exacto del equipo/protocolo."""
    if device_type in ("cisco_s300", "huawei"):
        cmds = render_template(
            device_type,
            "vlans.j2",
            {"vlans": [v.model_dump() for v in intent.vlans]},
        )
        return {
            "protocol": get_protocol_name(device_type),
            "format": "cli",
            "commands": cmds,
            "preview": "\n".join(cmds),
        }

    if device_type == "iosxe_restconf":
        payload = build_restconf_vlan_payload(intent)
        return {
            "protocol": get_protocol_name(device_type),
            "format": "json",
            "method": "PATCH",
            "endpoint": "/restconf/data/Cisco-IOS-XE-native:native/vlan",
            "payload": payload,
            "preview": json.dumps(payload, indent=2, ensure_ascii=False),
        }

    if device_type == "iosxe_netconf":
        xml_payload = build_netconf_vlan_payload(intent)
        return {
            "protocol": get_protocol_name(device_type),
            "format": "xml",
            "payload": xml_payload,
            "preview": xml_payload,
        }

    raise ValueError(f"Tipo de equipo no soportado: {device_type}")


def parse_vlans_output(device_type: str, raw_output: str) -> list[dict[str, Any]]:
    """Parsea tabla de VLANs usando NTC-Templates/TextFSM con fallback regex estricto."""
    if not raw_output or not raw_output.strip():
        return []

    # 1. JSON (RESTCONF)
    if device_type == "iosxe_restconf" or raw_output.lstrip().startswith("{"):
        try:
            data = json.loads(raw_output)
            vlan_list = (
                data.get("Cisco-IOS-XE-vlan:vlan-list")
                or data.get("Cisco-IOS-XE-native:vlan", {}).get("Cisco-IOS-XE-vlan:vlan-list")
                or data.get("Cisco-IOS-XE-native:native", {})
                .get("vlan", {})
                .get("Cisco-IOS-XE-vlan:vlan-list")
                or []
            )
            parsed_json: list[dict[str, Any]] = []
            for item in vlan_list:
                if "id" in item:
                    parsed_json.append(
                        {"id": int(item["id"]), "name": str(item.get("name", "")).strip()}
                    )
            if parsed_json:
                return sorted(parsed_json, key=lambda x: x["id"])
        except Exception:
            pass

    # 2. XML (NETCONF)
    if device_type == "iosxe_netconf" or raw_output.lstrip().startswith("<"):
        try:
            root = ET.fromstring(raw_output)
            found_xml: dict[int, str] = {}
            for elem in root.iter():
                tag = elem.tag.split("}")[-1]
                if tag == "vlan-list":
                    vid_text = ""
                    vname_text = ""
                    for child in elem:
                        ctag = child.tag.split("}")[-1]
                        if ctag == "id" and child.text:
                            vid_text = child.text.strip()
                        elif ctag == "name" and child.text:
                            vname_text = child.text.strip()
                    if vid_text.isdigit():
                        found_xml[int(vid_text)] = vname_text
            if found_xml:
                return [{"id": vid, "name": name} for vid, name in sorted(found_xml.items())]
        except Exception:
            pass

    # 3. NTC-Templates / TextFSM para CLI multivendor
    ntc_map = {
        "cisco_s300": ("cisco_s300", "show vlan"),
        "huawei": ("huawei_vrp", "display vlan"),
    }
    if device_type in ntc_map:
        platform, command = ntc_map[device_type]
        try:
            from ntc_templates.parse import parse_output

            rows = parse_output(platform=platform, command=command, data=raw_output)
            parsed_ntc: dict[int, str] = {}
            for row in rows:
                vid_raw = str(row.get("vlan_id") or row.get("vlan") or "").strip()
                if vid_raw.isdigit():
                    vname = str(
                        row.get("vlan_name")
                        or row.get("name")
                        or row.get("description")
                        or ""
                    ).strip()
                    parsed_ntc[int(vid_raw)] = vname
            if parsed_ntc:
                return [{"id": vid, "name": name} for vid, name in sorted(parsed_ntc.items())]
        except Exception:
            pass

    # 4. Fallback regex estricto por linea (evita falsos positivos por subcadena)
    found: dict[int, str] = {}
    for line in raw_output.splitlines():
        clean = line.strip()
        if not clean:
            continue
        m_row = re.match(r"^(\d{1,4})\s+([A-Za-z0-9._-]+)", clean)
        if m_row:
            vid = int(m_row.group(1))
            if 1 <= vid <= 4094:
                token = m_row.group(2).strip()
                if token.lower() in ("common", "super", "sub", "active", "static", "dynamic"):
                    found.setdefault(vid, "")
                else:
                    found[vid] = token
    return [{"id": vid, "name": name} for vid, name in sorted(found.items())]


def verify_expected_vlans(
    parsed_vlans: list[dict[str, Any]],
    intent: VlanIntent,
) -> tuple[list[int], list[str]]:
    """Valida que cada VLAN ID del intent exista realmente y detecta discrepancias de nombre."""
    by_id = {int(v["id"]): str(v.get("name", "")).strip() for v in parsed_vlans}
    missing_ids: list[int] = []
    name_mismatches: list[str] = []

    for item in intent.vlans:
        if item.id not in by_id:
            missing_ids.append(item.id)
        else:
            actual_name = by_id[item.id]
            if actual_name and actual_name != item.name:
                name_mismatches.append(
                    f"VLAN {item.id}: esperado '{item.name}', encontrado '{actual_name}'"
                )
    return missing_ids, name_mismatches


def extract_vlans_from_config(device_type: str, config_text: str) -> list[dict[str, Any]]:
    """Extrae definiciones de VLAN (id + name) desde un archivo de backup .cfg para rollback."""
    if not config_text or not config_text.strip():
        return []

    if device_type in ("iosxe_restconf", "iosxe_netconf"):
        return [
            v for v in parse_vlans_output(device_type, config_text) if 2 <= int(v["id"]) <= 4094
        ]

    vlans: dict[int, str] = {}
    lines = config_text.splitlines()
    current_vid: int | None = None

    if device_type == "cisco_s300":
        for line in lines:
            stripped = line.strip()
            m_iface = re.match(r"^interface\s+vlan\s+(\d{1,4})$", stripped, re.IGNORECASE)
            if m_iface:
                vid = int(m_iface.group(1))
                current_vid = vid if 2 <= vid <= 4094 else None
                if current_vid is not None:
                    vlans.setdefault(current_vid, f"VLAN_{current_vid}")
                continue
            if current_vid is not None:
                m_name = re.match(r"^name\s+([A-Za-z0-9_-]+)$", stripped, re.IGNORECASE)
                if m_name:
                    vlans[current_vid] = m_name.group(1)
                elif stripped.lower() in ("exit", "!"):
                    current_vid = None
    elif device_type == "huawei":
        for line in lines:
            stripped = line.strip()
            m_vlan = re.match(r"^vlan\s+(\d{1,4})$", stripped, re.IGNORECASE)
            if m_vlan:
                vid = int(m_vlan.group(1))
                current_vid = vid if 2 <= vid <= 4094 else None
                if current_vid is not None:
                    vlans.setdefault(current_vid, f"VLAN_{current_vid}")
                continue
            if current_vid is not None:
                m_desc = re.match(r"^description\s+([A-Za-z0-9_-]+)$", stripped, re.IGNORECASE)
                if m_desc:
                    vlans[current_vid] = m_desc.group(1)
                elif stripped.lower() in ("quit", "#"):
                    current_vid = None

    return [{"id": vid, "name": name} for vid, name in sorted(vlans.items())]


def _http_request(
    method: str,
    url: str,
    *,
    auth: tuple[str, str],
    headers: dict[str, str],
    verify_ssl: bool,
    json_body: Any = None,
    timeout: int = 20,
) -> requests.Response:
    """Wrapper HTTP que suprime InsecureRequestWarning solo si verify_ssl=False."""
    if not verify_ssl:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", urllib3.exceptions.InsecureRequestWarning)
            return requests.request(
                method=method,
                url=url,
                auth=auth,
                headers=headers,
                json=json_body,
                verify=False,
                timeout=timeout,
            )
    return requests.request(
        method=method,
        url=url,
        auth=auth,
        headers=headers,
        json=json_body,
        verify=True,
        timeout=timeout,
    )


def _compute_unified_diff(old_text: str, new_text: str, from_label: str, to_label: str) -> tuple[str, int]:
    diff_lines = list(
        difflib.unified_diff(
            old_text.splitlines(),
            new_text.splitlines(),
            fromfile=from_label,
            tofile=to_label,
            lineterm="",
        )
    )
    changed_lines = sum(
        1
        for line in diff_lines
        if line.startswith(("+", "-")) and not line.startswith(("+++", "---"))
    )
    return "\n".join(diff_lines), changed_lines


def _fetch_running_config(device: dict[str, Any], creds: dict[str, str]) -> str:
    dtype = device["device_type"]

    if dtype in ("cisco_s300", "huawei"):
        params = build_netmiko_params(device, creds)
        cmd = VENDOR_COMMANDS[dtype]["running_config"]

        def _op() -> str:
            with ConnectHandler(**params) as conn:
                return str(conn.send_command(cmd, read_timeout=60))

        return retry_transient(_op, attempts=2, base_delay=1.0)

    if dtype == "iosxe_restconf":
        port = int(device.get("port", 443))
        verify_ssl = bool(device.get("verify_ssl", True))
        url = f"https://{device['host']}:{port}/restconf/data/Cisco-IOS-XE-native:native"

        def _op_rest() -> str:
            resp = _http_request(
                "GET",
                url,
                auth=(creds["username"], creds["password"]),
                headers={"Accept": "application/yang-data+json"},
                verify_ssl=verify_ssl,
                timeout=20,
            )
            resp.raise_for_status()
            return json.dumps(resp.json(), indent=2, ensure_ascii=False)

        return retry_transient(
            _op_rest,
            attempts=2,
            base_delay=1.0,
            retryable_exceptions=(requests.Timeout, requests.ConnectionError),
        )

    if dtype == "iosxe_netconf":
        from ncclient import manager

        port = int(device.get("port", 830))
        hostkey_verify = bool(device.get("hostkey_verify", False))

        def _op_nc() -> str:
            with manager.connect(
                host=device["host"],
                port=port,
                username=creds["username"],
                password=creds["password"],
                hostkey_verify=hostkey_verify,
                device_params={"name": "iosxe"},
                timeout=20,
            ) as m:
                return str(m.get_config(source="running").xml)

        return retry_transient(_op_nc, attempts=2, base_delay=1.0)

    raise ValueError(f"Tipo no soportado: {dtype}")


def run_backup(
    device: dict[str, Any],
    creds: dict[str, str],
    *,
    actor: str = "",
    prefix: str = "",
    keep_last: int = 50,
    log_action: bool = True,
) -> dict[str, Any]:
    """Ejecuta backup real contra el equipo, guarda archivo atomico, calcula diff y poda historico."""
    t0 = time.perf_counter()
    name = device["name"]
    dtype = device["device_type"]
    protocol = get_protocol_name(dtype, str(device.get("transport", "ssh")))
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")

    try:
        config = _fetch_running_config(device, creds)

        dev_dir = BACKUPS_DIR / name
        latest_dir = BACKUPS_DIR / "latest"
        dev_dir.mkdir(parents=True, exist_ok=True)
        latest_dir.mkdir(parents=True, exist_ok=True)

        latest_file = latest_dir / f"{name}.cfg"
        previous = latest_file.read_text(encoding="utf-8") if latest_file.exists() else None

        fname = f"{prefix}{timestamp}.cfg" if prefix else f"{timestamp}.cfg"
        archive_file = dev_dir / fname
        atomic_write_text(archive_file, config)
        atomic_write_text(latest_file, config)

        diff_text = ""
        changed_lines = 0
        if previous is None:
            summary = f"Primer backup guardado ({archive_file.name})"
        elif previous == config:
            summary = f"Sin cambios respecto al ultimo backup ({archive_file.name})"
        else:
            diff_text, changed_lines = _compute_unified_diff(
                previous, config, "backup_anterior", archive_file.name
            )
            atomic_write_text(archive_file.with_suffix(".diff"), diff_text)
            summary = f"Cambios detectados ({changed_lines} lineas)"

        pruned = prune_device_backups(name, keep_last=keep_last)
        duration_ms = int((time.perf_counter() - t0) * 1000)

        if log_action:
            log_event(
                action="backup",
                device=name,
                device_type=dtype,
                protocol=protocol,
                status="OK",
                message=summary,
                actor=actor,
                simulate=False,
                duration_ms=duration_ms,
                diff_summary=f"{changed_lines} lineas modificadas" if changed_lines else "Sin cambios",
                details={
                    "file": str(archive_file),
                    "changed_lines": changed_lines,
                    "pruned_old": pruned,
                },
            )
        return {
            "ok": True,
            "device": name,
            "device_type": dtype,
            "protocol": protocol,
            "message": summary,
            "file": str(archive_file),
            "diff": diff_text,
            "changed_lines": changed_lines,
            "config": config,
            "duration_ms": duration_ms,
        }
    except Exception as exc:
        err_msg = str(exc)
        duration_ms = int((time.perf_counter() - t0) * 1000)
        if log_action:
            log_event(
                action="backup",
                device=name,
                device_type=dtype,
                protocol=protocol,
                status="ERROR",
                message=err_msg,
                actor=actor,
                simulate=False,
                duration_ms=duration_ms,
            )
        return {
            "ok": False,
            "device": name,
            "device_type": dtype,
            "protocol": protocol,
            "message": err_msg,
            "file": "",
            "diff": "",
            "changed_lines": 0,
            "config": "",
            "duration_ms": duration_ms,
        }


def run_vlan_deploy(
    device: dict[str, Any],
    creds: dict[str, str],
    intent: VlanIntent,
    take_backup: bool = True,
    save_startup: bool = True,
    confirm_timeout: int = 60,
    *,
    actor: str = "",
    action_name: str = "deploy_vlans",
) -> dict[str, Any]:
    """Aplica un VlanIntent validado con backup previo, verificacion estricta y diff post-cambio."""
    t0 = time.perf_counter()
    name = device["name"]
    dtype = device["device_type"]
    protocol = get_protocol_name(dtype, str(device.get("transport", "ssh")))
    artifact = build_change_artifact(dtype, intent)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")

    try:
        backup_note = "omitido"
        pre_config = ""
        if take_backup:
            bk = run_backup(
                device,
                creds,
                actor=actor,
                prefix="pre_change_",
                log_action=True,
            )
            if not bk["ok"]:
                raise RuntimeError(f"Fallo el backup previo obligatorio: {bk['message']}")
            backup_note = bk["file"]
            pre_config = bk["config"]

        parsed_vlans: list[dict[str, Any]] = []
        post_config = ""

        if dtype in ("cisco_s300", "huawei"):
            params = build_netmiko_params(device, creds)
            with ConnectHandler(**params) as conn:
                cfg_out = str(conn.send_config_set(artifact["commands"], read_timeout=60))
                vlan_out = str(conn.send_command(VENDOR_COMMANDS[dtype]["vlans"], read_timeout=30))
                parsed_vlans = parse_vlans_output(dtype, vlan_out)
                missing_ids, mismatches = verify_expected_vlans(parsed_vlans, intent)
                if missing_ids:
                    raise RuntimeError(
                        f"Verificacion post-cambio (TextFSM/regex) fallo: VLANs no encontradas {missing_ids}."
                    )
                if save_startup:
                    safe_save_config(conn, dtype)
                post_config = str(
                    conn.send_command(VENDOR_COMMANDS[dtype]["running_config"], read_timeout=60)
                )
            warn_suffix = f" (avisos de nombre: {'; '.join(mismatches)})" if mismatches else ""
            msg = (
                f"Aplicado via {protocol}, verificado con parser estricto "
                f"({'guardado en startup' if save_startup else 'solo en RAM'}){warn_suffix}."
            )
            raw_out = cfg_out

        elif dtype == "iosxe_restconf":
            port = int(device.get("port", 443))
            verify_ssl = bool(device.get("verify_ssl", True))
            url = f"https://{device['host']}:{port}{artifact['endpoint']}"
            headers = {
                "Accept": "application/yang-data+json",
                "Content-Type": "application/yang-data+json",
            }
            resp = _http_request(
                "PATCH",
                url,
                auth=(creds["username"], creds["password"]),
                headers=headers,
                json_body=artifact["payload"],
                verify_ssl=verify_ssl,
                timeout=20,
            )
            resp.raise_for_status()
            verify = _http_request(
                "GET",
                url,
                auth=(creds["username"], creds["password"]),
                headers={"Accept": "application/yang-data+json"},
                verify_ssl=verify_ssl,
                timeout=20,
            )
            verify.raise_for_status()
            verify_text = json.dumps(verify.json(), indent=2, ensure_ascii=False)
            parsed_vlans = parse_vlans_output("iosxe_restconf", verify_text)
            missing_ids, mismatches = verify_expected_vlans(parsed_vlans, intent)
            if missing_ids:
                raise RuntimeError(
                    f"Verificacion RESTCONF GET fallo: VLANs no encontradas {missing_ids}."
                )
            post_config = _fetch_running_config(device, creds)
            warn_suffix = f" (avisos: {'; '.join(mismatches)})" if mismatches else ""
            msg = (
                f"PATCH RESTCONF exitoso (HTTP {resp.status_code}) y VLANs verificadas via GET"
                f"{warn_suffix}."
            )
            raw_out = verify_text

        elif dtype == "iosxe_netconf":
            from ncclient import manager

            port = int(device.get("port", 830))
            hostkey_verify = bool(device.get("hostkey_verify", False))
            vlan_filter = (
                '<filter xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">'
                '<native xmlns="http://cisco.com/ns/yang/Cisco-IOS-XE-native"><vlan/></native>'
                "</filter>"
            )
            with manager.connect(
                host=device["host"],
                port=port,
                username=creds["username"],
                password=creds["password"],
                hostkey_verify=hostkey_verify,
                device_params={"name": "iosxe"},
                timeout=20,
            ) as m:
                caps = " ".join(m.server_capabilities)
                supports_candidate = ":candidate" in caps
                supports_confirmed = ":confirmed-commit" in caps

                if supports_candidate:
                    with m.locked("candidate"):
                        m.edit_config(target="candidate", config=artifact["payload"])
                        m.validate(source="candidate")
                        if supports_confirmed:
                            m.commit(confirmed=True, timeout=str(confirm_timeout))
                            running_vlan_xml = str(
                                m.get_config(source="running", filter=vlan_filter).xml
                            )
                            parsed_vlans = parse_vlans_output("iosxe_netconf", running_vlan_xml)
                            missing_ids, mismatches = verify_expected_vlans(parsed_vlans, intent)
                            if missing_ids:
                                try:
                                    m.cancel_commit()
                                except Exception:
                                    pass
                                raise RuntimeError(
                                    f"Verificacion durante confirmed-commit fallo (VLANs faltantes {missing_ids}); rollback activado."
                                )
                            m.commit()
                            msg = (
                                f"NETCONF validado (YANG), verificado durante confirmed-commit "
                                f"({confirm_timeout}s) y confirmado definitivamente."
                            )
                        else:
                            m.commit()
                            running_vlan_xml = str(
                                m.get_config(source="running", filter=vlan_filter).xml
                            )
                            parsed_vlans = parse_vlans_output("iosxe_netconf", running_vlan_xml)
                            missing_ids, _ = verify_expected_vlans(parsed_vlans, intent)
                            if missing_ids:
                                raise RuntimeError(
                                    f"Verificacion NETCONF fallo: VLANs faltantes {missing_ids}."
                                )
                            msg = "NETCONF validado en candidate, aplicado y verificado en running."
                else:
                    m.edit_config(target="running", config=artifact["payload"])
                    running_vlan_xml = str(m.get_config(source="running", filter=vlan_filter).xml)
                    parsed_vlans = parse_vlans_output("iosxe_netconf", running_vlan_xml)
                    missing_ids, _ = verify_expected_vlans(parsed_vlans, intent)
                    if missing_ids:
                        raise RuntimeError(
                            f"Verificacion NETCONF (running) fallo: VLANs faltantes {missing_ids}."
                        )
                    msg = "NETCONF aplicado y verificado sobre datastore running."

                post_config = str(m.get_config(source="running").xml)
                raw_out = artifact["preview"]
        else:
            raise ValueError(f"Tipo de equipo no soportado: {dtype}")

        post_backup_file = ""
        diff_text = ""
        changed_lines = 0
        if post_config:
            dev_dir = BACKUPS_DIR / name
            latest_dir = BACKUPS_DIR / "latest"
            dev_dir.mkdir(parents=True, exist_ok=True)
            latest_dir.mkdir(parents=True, exist_ok=True)
            post_file = dev_dir / f"post_change_{timestamp}.cfg"
            atomic_write_text(post_file, post_config)
            atomic_write_text(latest_dir / f"{name}.cfg", post_config)
            post_backup_file = str(post_file)
            if pre_config:
                diff_text, changed_lines = _compute_unified_diff(
                    pre_config, post_config, "pre_change", post_file.name
                )
                if diff_text:
                    atomic_write_text(post_file.with_suffix(".diff"), diff_text)
            prune_device_backups(name, keep_last=50)

        duration_ms = int((time.perf_counter() - t0) * 1000)
        log_event(
            action=action_name,
            device=name,
            device_type=dtype,
            protocol=protocol,
            status="OK",
            message=msg,
            actor=actor,
            simulate=False,
            duration_ms=duration_ms,
            diff_summary=f"{changed_lines} lineas cambiadas" if changed_lines else "Sin diff",
            details={
                "vlans": [v.model_dump() for v in intent.vlans],
                "backup": backup_note,
                "post_backup": post_backup_file,
                "changed_lines": changed_lines,
            },
        )
        return {
            "ok": True,
            "device": name,
            "protocol": protocol,
            "message": msg,
            "output": raw_out,
            "backup_file": backup_note,
            "post_backup_file": post_backup_file,
            "diff": diff_text,
            "changed_lines": changed_lines,
            "verified_vlans": parsed_vlans,
            "duration_ms": duration_ms,
        }
    except Exception as exc:
        err_msg = str(exc)
        duration_ms = int((time.perf_counter() - t0) * 1000)
        log_event(
            action=action_name,
            device=name,
            device_type=dtype,
            protocol=protocol,
            status="ERROR",
            message=err_msg,
            actor=actor,
            simulate=False,
            duration_ms=duration_ms,
            details={"vlans": [v.model_dump() for v in intent.vlans]},
        )
        return {
            "ok": False,
            "device": name,
            "protocol": protocol,
            "message": err_msg,
            "output": "",
            "backup_file": "",
            "post_backup_file": "",
            "diff": "",
            "changed_lines": 0,
            "verified_vlans": [],
            "duration_ms": duration_ms,
        }


def build_rollback_plan(device: dict[str, Any], snapshot_path: Path) -> dict[str, Any]:
    """Genera un plan Dry-Run de rollback de VLANs a partir de un backup historico .cfg."""
    dtype = device["device_type"]
    snapshot_text = snapshot_path.read_text(encoding="utf-8")
    extracted = extract_vlans_from_config(dtype, snapshot_text)
    if not extracted:
        raise ValueError(
            f"No se detectaron VLANs (ID 2..4094) restaurables en {snapshot_path.name}."
        )
    intent = VlanIntent(vlans=[VlanItem(id=v["id"], name=v["name"]) for v in extracted])
    artifact = build_change_artifact(dtype, intent)
    return {
        "intent": intent,
        "artifact": artifact,
        "vlans": extracted,
        "snapshot_name": snapshot_path.name,
    }


def run_rollback_from_snapshot(
    device: dict[str, Any],
    creds: dict[str, str],
    snapshot_path: Path,
    *,
    save_startup: bool = True,
    confirm_timeout: int = 60,
    actor: str = "",
) -> dict[str, Any]:
    """Restaura las VLANs de un snapshot previo usando el flujo controlado con auditoria."""
    plan = build_rollback_plan(device, snapshot_path)
    return run_vlan_deploy(
        device=device,
        creds=creds,
        intent=plan["intent"],
        take_backup=True,
        save_startup=save_startup,
        confirm_timeout=confirm_timeout,
        actor=actor,
        action_name="rollback_vlans",
    )


def run_audit(
    device: dict[str, Any],
    creds: dict[str, str],
    *,
    actor: str = "",
) -> dict[str, Any]:
    """Ejecuta auditoria de solo lectura (version, VLANs parseadas, interfaces)."""
    t0 = time.perf_counter()
    name = device["name"]
    dtype = device["device_type"]
    protocol = get_protocol_name(dtype, str(device.get("transport", "ssh")))

    try:
        if dtype in ("cisco_s300", "huawei"):
            params = build_netmiko_params(device, creds)
            cmds = VENDOR_COMMANDS[dtype]

            def _op_cli() -> dict[str, str]:
                collected: dict[str, str] = {}
                with ConnectHandler(**params) as conn:
                    for key in ("version", "vlans", "interfaces"):
                        collected[key] = str(conn.send_command(cmds[key], read_timeout=45))
                return collected

            outputs = retry_transient(_op_cli, attempts=2, base_delay=1.0)
        elif dtype == "iosxe_restconf":
            port = int(device.get("port", 443))
            verify_ssl = bool(device.get("verify_ssl", True))
            base = f"https://{device['host']}:{port}"
            endpoints = {
                "version": "/restconf/data/Cisco-IOS-XE-native:native/version",
                "vlans": "/restconf/data/Cisco-IOS-XE-native:native/vlan",
                "interfaces": "/restconf/data/ietf-interfaces:interfaces",
            }

            def _op_rest() -> dict[str, str]:
                collected: dict[str, str] = {}
                for key, ep in endpoints.items():
                    r = _http_request(
                        "GET",
                        base + ep,
                        auth=(creds["username"], creds["password"]),
                        headers={"Accept": "application/yang-data+json"},
                        verify_ssl=verify_ssl,
                        timeout=20,
                    )
                    r.raise_for_status()
                    collected[key] = json.dumps(r.json(), indent=2, ensure_ascii=False)
                return collected

            outputs = retry_transient(
                _op_rest,
                attempts=2,
                base_delay=1.0,
                retryable_exceptions=(requests.Timeout, requests.ConnectionError),
            )
        elif dtype == "iosxe_netconf":
            from ncclient import manager

            port = int(device.get("port", 830))
            hostkey_verify = bool(device.get("hostkey_verify", False))

            def _op_nc() -> dict[str, str]:
                with manager.connect(
                    host=device["host"],
                    port=port,
                    username=creds["username"],
                    password=creds["password"],
                    hostkey_verify=hostkey_verify,
                    device_params={"name": "iosxe"},
                    timeout=20,
                ) as m:
                    return {
                        "version": "Capacidades NETCONF negociadas:\n"
                        + "\n".join(list(m.server_capabilities)[:20]),
                        "vlans": str(m.get_config(source="running").xml)[:4000],
                        "interfaces": "Consulta NETCONF completada.",
                    }

            outputs = retry_transient(_op_nc, attempts=2, base_delay=1.0)
        else:
            raise ValueError(f"Tipo no soportado: {dtype}")

        parsed_vlans = parse_vlans_output(dtype, outputs.get("vlans", ""))
        duration_ms = int((time.perf_counter() - t0) * 1000)

        log_event(
            action="audit",
            device=name,
            device_type=dtype,
            protocol=protocol,
            status="OK",
            message=f"Auditoria completada ({len(parsed_vlans)} VLANs detectadas)",
            actor=actor,
            simulate=False,
            duration_ms=duration_ms,
            details={"vlan_count": len(parsed_vlans)},
        )
        return {
            "ok": True,
            "device": name,
            "host": device["host"],
            "device_type": dtype,
            "protocol": protocol,
            "status": "OK",
            "error": "",
            "outputs": outputs,
            "parsed_vlans": parsed_vlans,
            "vlan_count": len(parsed_vlans),
            "duration_ms": duration_ms,
        }
    except Exception as exc:
        err_msg = str(exc)
        duration_ms = int((time.perf_counter() - t0) * 1000)
        log_event(
            action="audit",
            device=name,
            device_type=dtype,
            protocol=protocol,
            status="ERROR",
            message=err_msg,
            actor=actor,
            simulate=False,
            duration_ms=duration_ms,
        )
        return {
            "ok": False,
            "device": name,
            "host": device["host"],
            "device_type": dtype,
            "protocol": protocol,
            "status": "ERROR",
            "error": err_msg,
            "outputs": {},
            "parsed_vlans": [],
            "vlan_count": 0,
            "duration_ms": duration_ms,
        }


def run_backups_concurrent(
    devices: list[dict[str, Any]],
    creds_provider: Callable[[dict[str, Any]], dict[str, str]],
    *,
    max_workers: int = 5,
    actor: str = "",
    on_progress: Callable[[int, int, dict[str, Any]], None] | None = None,
) -> list[dict[str, Any]]:
    """Ejecuta backups en paralelo respetando el orden original del inventario."""
    if not devices:
        return []
    workers = max(1, min(int(max_workers), len(devices), 10))
    order = {d["name"]: idx for idx, d in enumerate(devices)}
    results: list[dict[str, Any]] = []
    completed = 0

    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {
            pool.submit(run_backup, dev, creds_provider(dev), actor=actor): dev
            for dev in devices
        }
        for fut in as_completed(future_map):
            res = fut.result()
            results.append(res)
            completed += 1
            if on_progress is not None:
                on_progress(completed, len(devices), res)

    results.sort(key=lambda r: order.get(r["device"], 9999))
    return results


def run_audits_concurrent(
    devices: list[dict[str, Any]],
    creds_provider: Callable[[dict[str, Any]], dict[str, str]],
    *,
    max_workers: int = 5,
    actor: str = "",
    on_progress: Callable[[int, int, dict[str, Any]], None] | None = None,
) -> list[dict[str, Any]]:
    """Ejecuta auditorias de solo lectura en paralelo manteniendo el orden del inventario."""
    if not devices:
        return []
    workers = max(1, min(int(max_workers), len(devices), 10))
    order = {d["name"]: idx for idx, d in enumerate(devices)}
    results: list[dict[str, Any]] = []
    completed = 0

    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {
            pool.submit(run_audit, dev, creds_provider(dev), actor=actor): dev
            for dev in devices
        }
        for fut in as_completed(future_map):
            res = fut.result()
            results.append(res)
            completed += 1
            if on_progress is not None:
                on_progress(completed, len(devices), res)

    results.sort(key=lambda r: order.get(r["device"], 9999))
    return results


def run_restconf_explorer(
    host: str,
    port: int,
    endpoint: str,
    method: str,
    username: str,
    password: str,
    body_json: str = "",
    *,
    verify_ssl: bool = True,
    actor: str = "",
) -> dict[str, Any]:
    """Cliente RESTCONF de produccion validado y auditado en SQLite."""
    t0 = time.perf_counter()
    req_model = RestconfRequestModel(
        host=host,
        port=int(port),
        method=method,  # type: ignore[arg-type]
        endpoint=endpoint,
        verify_ssl=verify_ssl,
    )
    url = f"https://{req_model.host}:{req_model.port}{req_model.endpoint}"

    if not username or not password:
        raise ValueError(
            "Debes proporcionar usuario y contraseña válidos (en Credenciales de equipos de la barra lateral o en secrets/.env)."
        )

    headers = {
        "Accept": "application/yang-data+json",
        "Content-Type": "application/yang-data+json",
    }
    payload = (
        json.loads(body_json)
        if body_json.strip() and req_model.method in ("POST", "PUT", "PATCH")
        else None
    )
    try:
        resp = _http_request(
            req_model.method,
            url,
            auth=(username, password),
            headers=headers,
            json_body=payload,
            verify_ssl=req_model.verify_ssl,
            timeout=20,
        )
        try:
            formatted = json.dumps(resp.json(), indent=2, ensure_ascii=False)
        except Exception:
            formatted = resp.text or f"(Sin cuerpo - HTTP {resp.status_code})"

        duration_ms = int((time.perf_counter() - t0) * 1000)
        log_event(
            action="restconf_explorer",
            device=req_model.host,
            device_type="iosxe_restconf",
            protocol="HTTPS / RESTCONF (YANG + JSON)",
            status="OK" if resp.ok else "ERROR",
            message=f"{req_model.method} {req_model.endpoint} -> HTTP {resp.status_code}",
            actor=actor,
            simulate=False,
            duration_ms=duration_ms,
            details={
                "method": req_model.method,
                "endpoint": req_model.endpoint,
                "status_code": resp.status_code,
                "verify_ssl": req_model.verify_ssl,
            },
        )
        return {
            "ok": resp.ok,
            "status_code": resp.status_code,
            "url": url,
            "method": req_model.method,
            "response": formatted,
            "duration_ms": duration_ms,
        }
    except Exception as exc:
        duration_ms = int((time.perf_counter() - t0) * 1000)
        log_event(
            action="restconf_explorer",
            device=req_model.host,
            device_type="iosxe_restconf",
            protocol="HTTPS / RESTCONF (YANG + JSON)",
            status="ERROR",
            message=f"{req_model.method} {req_model.endpoint} fallo: {exc}",
            actor=actor,
            simulate=False,
            duration_ms=duration_ms,
            details={"method": req_model.method, "endpoint": req_model.endpoint},
        )
        raise


# ---------------------------------------------------------------------------
# NOC Operativo: Monitor de conectividad/latencia en vivo y Buscador MAC/Puerto
# ---------------------------------------------------------------------------
def probe_device_reachability(
    device: dict[str, Any],
    *,
    timeout: float = 2.0,
) -> dict[str, Any]:
    """Verifica conectividad TCP al puerto real del equipo (22/23/443/830) y mide latencia en ms."""
    name = device["name"]
    host = device["host"]
    dtype = device["device_type"]
    transport = str(device.get("transport", "ssh")).strip().lower()
    port = int(device.get("port") or default_port_for(dtype, transport))
    protocol = get_protocol_name(dtype, transport)
    checked_at = datetime.now().strftime("%H:%M:%S")

    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        return {
            "device": name,
            "host": host,
            "device_type": dtype,
            "transport": transport,
            "protocol": protocol,
            "port": port,
            "site": device.get("site", ""),
            "group": device.get("group", ""),
            "online": True,
            "status": "ONLINE",
            "latency_ms": latency_ms,
            "error": "",
            "checked_at": checked_at,
        }
    except Exception as exc:
        return {
            "device": name,
            "host": host,
            "device_type": dtype,
            "transport": transport,
            "protocol": protocol,
            "port": port,
            "site": device.get("site", ""),
            "group": device.get("group", ""),
            "online": False,
            "status": "OFFLINE",
            "latency_ms": None,
            "error": str(exc),
            "checked_at": checked_at,
        }


def probe_inventory_concurrent(
    devices: list[dict[str, Any]],
    *,
    timeout: float = 2.0,
    max_workers: int = 10,
) -> list[dict[str, Any]]:
    """Sondea en paralelo la conectividad y latencia de todos los equipos del inventario."""
    if not devices:
        return []
    workers = max(1, min(int(max_workers), len(devices), 20))
    order = {d["name"]: idx for idx, d in enumerate(devices)}
    results: list[dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(probe_device_reachability, dev, timeout=timeout) for dev in devices]
        for fut in as_completed(futures):
            results.append(fut.result())

    results.sort(key=lambda r: order.get(r["device"], 9999))
    return results


def parse_mac_table_output(device_type: str, raw_output: str) -> list[dict[str, Any]]:
    """Parsea tablas MAC de Cisco SF300, Huawei VRP5, RESTCONF y NETCONF con NTC-Templates + regex."""
    if not raw_output or not raw_output.strip():
        return []

    entries: list[dict[str, Any]] = []

    # 1. JSON (RESTCONF Cisco-IOS-XE-matm-oper)
    if device_type == "iosxe_restconf" or raw_output.lstrip().startswith("{"):
        try:
            data = json.loads(raw_output)
            matm = data.get("Cisco-IOS-XE-matm-oper:matm-oper-data", data)
            tables = matm.get("matm-table", []) if isinstance(matm, dict) else []
            for tbl in tables:
                vlan_id = str(tbl.get("vlan-id-number", ""))
                for row in tbl.get("matm-mac-entry", []):
                    mac_raw = str(row.get("mac", "")).strip()
                    if mac_raw:
                        entries.append(
                            {
                                "mac": format_mac_colon(mac_raw),
                                "mac_hex": re.sub(r"[^0-9a-fA-F]", "", mac_raw).lower(),
                                "vlan": vlan_id,
                                "port": str(row.get("port", "")).strip(),
                                "type": str(row.get("mat-addr-type", "dynamic")).strip(),
                            }
                        )
            if entries:
                return entries
        except Exception:
            pass

    # 2. NTC-Templates / TextFSM para Cisco SF300 y Huawei VRP
    ntc_map = {
        "cisco_s300": ("cisco_s300", "show mac address-table"),
        "huawei": ("huawei_vrp", "display mac-address"),
    }
    if device_type in ntc_map:
        platform, command = ntc_map[device_type]
        try:
            from ntc_templates.parse import parse_output

            rows = parse_output(platform=platform, command=command, data=raw_output)
            for row in rows:
                mac_raw = str(
                    row.get("destination_address")
                    or row.get("mac_address")
                    or row.get("mac")
                    or ""
                ).strip()
                if not mac_raw:
                    continue
                port_raw = (
                    row.get("destination_port")
                    or row.get("ports")
                    or row.get("port")
                    or row.get("interface")
                    or ""
                )
                if isinstance(port_raw, list):
                    port_str = ", ".join(str(p) for p in port_raw if p)
                else:
                    port_str = str(port_raw).strip()
                entries.append(
                    {
                        "mac": format_mac_colon(mac_raw),
                        "mac_hex": re.sub(r"[^0-9a-fA-F]", "", mac_raw).lower(),
                        "vlan": str(row.get("vlan_id") or row.get("vlan") or "").strip(),
                        "port": port_str,
                        "type": str(row.get("type") or "dynamic").strip(),
                    }
                )
            if entries:
                return entries
        except Exception:
            pass

    # 3. Fallback regex robusto (Cisco SF300: vlan mac port type | Huawei: mac vlan/- port type)
    mac_pattern = re.compile(
        r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}|[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}|[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})"
    )
    for line in raw_output.splitlines():
        clean = line.strip()
        if not clean:
            continue
        m_mac = mac_pattern.search(clean)
        if not m_mac:
            continue
        mac_raw = m_mac.group(1)
        tokens = clean.split()
        vlan_val = ""
        port_val = ""
        entry_type = "dynamic"

        # Cisco SF300: "100   aa:bb:cc:dd:ee:ff   gi1/0/12   dynamic"
        if len(tokens) >= 3 and tokens[0].isdigit() and tokens[1] == mac_raw:
            vlan_val = tokens[0]
            port_val = tokens[2]
            if len(tokens) >= 4:
                entry_type = tokens[3]
        # Huawei VRP: "aabb-ccdd-eeff   100/-/-   GE0/0/12   dynamic" o "aabb-ccdd-eeff 100 GE0/0/12 dynamic"
        elif len(tokens) >= 3 and tokens[0] == mac_raw:
            vlan_tok = tokens[1].split("/")[0]
            vlan_val = vlan_tok if vlan_tok.isdigit() else tokens[1]
            port_val = tokens[2]
            if len(tokens) >= 4:
                entry_type = tokens[3]
        else:
            # Extraccion generica conservadora
            rest = [t for t in tokens if t != mac_raw]
            for t in rest:
                if not vlan_val and t.isdigit() and 1 <= int(t) <= 4094:
                    vlan_val = t
                elif not port_val and ("/" in t or t.lower().startswith(("gi", "fa", "ge", "xge", "eth", "po"))):
                    port_val = t
                elif t.lower() in ("dynamic", "static", "self", "security", "blackhole"):
                    entry_type = t

        entries.append(
            {
                "mac": format_mac_colon(mac_raw),
                "mac_hex": re.sub(r"[^0-9a-fA-F]", "", mac_raw).lower(),
                "vlan": vlan_val,
                "port": port_val,
                "type": entry_type,
            }
        )

    return entries


def search_mac_on_device(
    device: dict[str, Any],
    creds: dict[str, str],
    normalized_mac_hex: str,
) -> dict[str, Any]:
    """Consulta la tabla MAC de un equipo y retorna coincidencias enriquecidas con deteccion de uplink."""
    t0 = time.perf_counter()
    name = device["name"]
    dtype = device["device_type"]
    transport = str(device.get("transport", "ssh")).strip().lower()
    protocol = get_protocol_name(dtype, transport)

    try:
        if dtype in ("cisco_s300", "huawei"):
            params = build_netmiko_params(device, creds)
            cmd = VENDOR_COMMANDS[dtype]["mac_table"]
            with ConnectHandler(**params) as conn:
                raw_out = str(conn.send_command(cmd, read_timeout=45))
        elif dtype == "iosxe_restconf":
            port = int(device.get("port", 443))
            verify_ssl = bool(device.get("verify_ssl", True))
            url = f"https://{device['host']}:{port}/restconf/data/Cisco-IOS-XE-matm-oper:matm-oper-data"
            resp = _http_request(
                "GET",
                url,
                auth=(creds["username"], creds["password"]),
                headers={"Accept": "application/yang-data+json"},
                verify_ssl=verify_ssl,
                timeout=20,
            )
            resp.raise_for_status()
            raw_out = json.dumps(resp.json(), ensure_ascii=False)
        else:
            raise ValueError(f"Busqueda de tabla MAC no soportada para {dtype}.")

        all_entries = parse_mac_table_output(dtype, raw_out)
        # Cuenta cuantas MACs hay por puerto para distinguir puerto de acceso vs trunk/uplink
        port_counts: dict[str, int] = {}
        for item in all_entries:
            p = item.get("port", "")
            if p:
                port_counts[p] = port_counts.get(p, 0) + 1

        matches: list[dict[str, Any]] = []
        for item in all_entries:
            if normalized_mac_hex in item["mac_hex"]:
                port_name = item["port"]
                count_on_port = port_counts.get(port_name, 1)
                if port_name.lower().startswith(("po", "eth-trunk", "trunk")) or count_on_port > 3:
                    port_hint = f"Posible Uplink/Trunk ({count_on_port} MACs)"
                elif count_on_port == 1:
                    port_hint = "Puerto de acceso (1 MAC)"
                else:
                    port_hint = f"Acceso compartido ({count_on_port} MACs)"
                matches.append(
                    {
                        "Switch": name,
                        "Host": device["host"],
                        "Sitio": device.get("site", ""),
                        "Protocolo": protocol,
                        "MAC": item["mac"],
                        "VLAN": item["vlan"],
                        "Puerto": port_name,
                        "Tipo": item["type"],
                        "Rol de puerto": port_hint,
                    }
                )

        duration_ms = int((time.perf_counter() - t0) * 1000)
        return {
            "ok": True,
            "device": name,
            "host": device["host"],
            "protocol": protocol,
            "total_table_entries": len(all_entries),
            "matches": matches,
            "duration_ms": duration_ms,
            "error": "",
        }
    except Exception as exc:
        duration_ms = int((time.perf_counter() - t0) * 1000)
        return {
            "ok": False,
            "device": name,
            "host": device["host"],
            "protocol": protocol,
            "total_table_entries": 0,
            "matches": [],
            "duration_ms": duration_ms,
            "error": str(exc),
        }


def search_mac_concurrent(
    devices: list[dict[str, Any]],
    creds_provider: Callable[[dict[str, Any]], dict[str, str]],
    mac_query: str,
    *,
    max_workers: int = 6,
    actor: str = "",
) -> dict[str, Any]:
    """Busca una MAC completa o parcial en paralelo en multiples switches y registra auditoria."""
    t0 = time.perf_counter()
    norm_hex = normalize_mac_query(mac_query)
    if not devices:
        return {
            "query_hex": norm_hex,
            "matches": [],
            "device_statuses": [],
            "total_matches": 0,
            "queried_devices": 0,
            "error_count": 0,
            "duration_ms": 0,
        }

    workers = max(1, min(int(max_workers), len(devices), 10))
    order = {d["name"]: idx for idx, d in enumerate(devices)}
    statuses: list[dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(search_mac_on_device, dev, creds_provider(dev), norm_hex)
            for dev in devices
        ]
        for fut in as_completed(futures):
            statuses.append(fut.result())

    statuses.sort(key=lambda s: order.get(s["device"], 9999))
    all_matches: list[dict[str, Any]] = []
    for st_row in statuses:
        all_matches.extend(st_row["matches"])

    error_count = sum(1 for s in statuses if not s["ok"])
    duration_ms = int((time.perf_counter() - t0) * 1000)

    log_event(
        action="mac_search",
        device="global",
        device_type="noc",
        protocol="Multivendor",
        status="OK" if error_count == 0 else "ERROR",
        message=(
            f"Busqueda MAC '{mac_query.strip()}': {len(all_matches)} coincidencia(s) en "
            f"{len(devices)} switch(es) ({error_count} error/es)"
        ),
        actor=actor,
        simulate=False,
        duration_ms=duration_ms,
        details={
            "query": mac_query.strip(),
            "normalized_hex": norm_hex,
            "matches": len(all_matches),
            "devices": len(devices),
            "errors": error_count,
        },
    )

    return {
        "query_hex": norm_hex,
        "matches": all_matches,
        "device_statuses": statuses,
        "total_matches": len(all_matches),
        "queried_devices": len(devices),
        "error_count": error_count,
        "duration_ms": duration_ms,
    }


# ---------------------------------------------------------------------------
# Gestion Avanzada de Switches: Configuracion segura de puertos (Access/Trunk)
# ---------------------------------------------------------------------------
def build_port_change_artifact(device_type: str, port_cfg: PortConfigModel) -> dict[str, Any]:
    """Genera los comandos CLI exactos para configurar un puerto en Cisco SF300 o Huawei S5735."""
    if device_type not in ("cisco_s300", "huawei"):
        raise ValueError(
            f"La configuracion de puertos CLI actualmente soporta Cisco SF300 y Huawei S5735 (recibido: {device_type})."
        )
    context = {
        "interface": port_cfg.interface,
        "mode": port_cfg.mode,
        "access_vlan": port_cfg.access_vlan,
        "trunk_allowed_vlans": port_cfg.trunk_allowed_vlans,
        "huawei_trunk_vlans": port_cfg.huawei_trunk_vlans_expr(),
        "native_vlan": port_cfg.native_vlan,
        "description": port_cfg.description,
        "admin_state": port_cfg.admin_state,
        "edge_port": port_cfg.edge_port,
    }
    cmds = render_template(device_type, "port_config.j2", context)
    return {
        "protocol": get_protocol_name(device_type),
        "format": "cli",
        "commands": cmds,
        "preview": "\n".join(cmds),
    }


def run_port_config(
    device: dict[str, Any],
    creds: dict[str, str],
    port_cfg: PortConfigModel,
    *,
    take_backup: bool = True,
    save_startup: bool = True,
    actor: str = "",
) -> dict[str, Any]:
    """Aplica configuracion de puerto validada con backup previo, post-diff y auditoria SQLite."""
    t0 = time.perf_counter()
    name = device["name"]
    dtype = device["device_type"]
    transport = str(device.get("transport", "ssh")).strip().lower()
    protocol = get_protocol_name(dtype, transport)
    artifact = build_port_change_artifact(dtype, port_cfg)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")

    try:
        backup_note = "omitido"
        pre_config = ""
        if take_backup:
            bk = run_backup(
                device,
                creds,
                actor=actor,
                prefix="pre_port_",
                log_action=True,
            )
            if not bk["ok"]:
                raise RuntimeError(f"Fallo el backup previo obligatorio: {bk['message']}")
            backup_note = bk["file"]
            pre_config = bk["config"]

        params = build_netmiko_params(device, creds)
        with ConnectHandler(**params) as conn:
            cfg_out = str(conn.send_config_set(artifact["commands"], read_timeout=60))
            if save_startup:
                safe_save_config(conn, dtype)
            post_config = str(
                conn.send_command(VENDOR_COMMANDS[dtype]["running_config"], read_timeout=60)
            )

        dev_dir = BACKUPS_DIR / name
        latest_dir = BACKUPS_DIR / "latest"
        dev_dir.mkdir(parents=True, exist_ok=True)
        latest_dir.mkdir(parents=True, exist_ok=True)
        post_file = dev_dir / f"post_port_{timestamp}.cfg"
        atomic_write_text(post_file, post_config)
        atomic_write_text(latest_dir / f"{name}.cfg", post_config)

        diff_text = ""
        changed_lines = 0
        if pre_config:
            diff_text, changed_lines = _compute_unified_diff(
                pre_config, post_config, "pre_port", post_file.name
            )
            if diff_text:
                atomic_write_text(post_file.with_suffix(".diff"), diff_text)
        prune_device_backups(name, keep_last=50)

        msg = (
            f"Puerto {port_cfg.interface} configurado ({port_cfg.mode.upper()}, "
            f"estado={port_cfg.admin_state.upper()}, "
            f"{'guardado en startup' if save_startup else 'solo en RAM'})."
        )
        duration_ms = int((time.perf_counter() - t0) * 1000)
        log_event(
            action="configure_port",
            device=name,
            device_type=dtype,
            protocol=protocol,
            status="OK",
            message=msg,
            actor=actor,
            simulate=False,
            duration_ms=duration_ms,
            diff_summary=f"{changed_lines} lineas cambiadas" if changed_lines else "Sin diff",
            details={
                "port_config": port_cfg.model_dump(),
                "backup": backup_note,
                "post_backup": str(post_file),
                "changed_lines": changed_lines,
            },
        )
        return {
            "ok": True,
            "device": name,
            "protocol": protocol,
            "message": msg,
            "output": cfg_out,
            "backup_file": backup_note,
            "post_backup_file": str(post_file),
            "diff": diff_text,
            "changed_lines": changed_lines,
            "duration_ms": duration_ms,
        }
    except Exception as exc:
        err_msg = str(exc)
        duration_ms = int((time.perf_counter() - t0) * 1000)
        log_event(
            action="configure_port",
            device=name,
            device_type=dtype,
            protocol=protocol,
            status="ERROR",
            message=err_msg,
            actor=actor,
            simulate=False,
            duration_ms=duration_ms,
            details={"port_config": port_cfg.model_dump()},
        )
        return {
            "ok": False,
            "device": name,
            "protocol": protocol,
            "message": err_msg,
            "output": "",
            "backup_file": "",
            "post_backup_file": "",
            "diff": "",
            "changed_lines": 0,
            "duration_ms": duration_ms,
        }
