"""Utilidades compartidas para automatizacion multivendor (Cisco SF300 + Huawei S5735)."""

from __future__ import annotations

import csv
import getpass
import io
import os
import re
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
import zipfile
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

import yaml
from dotenv import load_dotenv
from jinja2 import Environment, FileSystemLoader
from pydantic import ValidationError

from models import DeviceModel, default_port_for

BASE_DIR = Path(__file__).resolve().parent
INVENTORY_FILE = BASE_DIR / "inventory.yaml"
VLANS_VARS_FILE = BASE_DIR / "config_vars" / "vlans.yaml"
TEMPLATES_DIR = BASE_DIR / "templates"
BACKUPS_DIR = BASE_DIR / "backups"
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"

_FILE_WRITE_LOCK = threading.Lock()
_T = TypeVar("_T")

# Mapeo de tipos Netmiko cuando el transporte es Telnet
TELNET_DEVICE_TYPE_MAP: dict[str, str] = {
    "cisco_s300": "cisco_s300_telnet",
    "huawei": "huawei_telnet",
}

# Comandos de solo lectura equivalentes por fabricante
VENDOR_COMMANDS: dict[str, dict[str, str]] = {
    "cisco_s300": {
        "running_config": "show running-config",
        "version": "show version",
        "vlans": "show vlan",
        "interfaces": "show interfaces status",
        "mac_table": "show mac address-table",
    },
    "huawei": {
        "running_config": "display current-configuration",
        "version": "display version",
        "vlans": "display vlan",
        "interfaces": "display interface brief",
        "mac_table": "display mac-address",
    },
    "iosxe_restconf": {
        "running_config": "GET /restconf/data/Cisco-IOS-XE-native:native",
        "version": "GET /restconf/data/Cisco-IOS-XE-native:native/version",
        "vlans": "GET /restconf/data/Cisco-IOS-XE-native:native/vlan",
        "interfaces": "GET /restconf/data/ietf-interfaces:interfaces",
        "mac_table": "GET /restconf/data/Cisco-IOS-XE-matm-oper:matm-oper-data",
    },
    "iosxe_netconf": {
        "running_config": "<get-config><source><running/></source></get-config>",
        "version": "<get><filter>Cisco-IOS-XE-native:native/version</filter></get>",
        "vlans": "<get-config><filter>Cisco-IOS-XE-native:native/vlan</filter></get-config>",
        "interfaces": "<get><filter>ietf-interfaces:interfaces</filter></get>",
        "mac_table": "<get><filter>Cisco-IOS-XE-matm-oper:matm-oper-data</filter></get>",
    },
}


def atomic_write_text(path: Path, content: str, encoding: str = "utf-8") -> None:
    """Escribe un archivo de forma atomica (archivo temporal + os.replace) bajo lock."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with _FILE_WRITE_LOCK:
        fd, tmp_name = tempfile.mkstemp(
            dir=str(path.parent),
            prefix=f".{path.name}.",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding=encoding, newline="\n") as fh:
                fh.write(content)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, path)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise


def retry_transient(
    fn: Callable[[], _T],
    *,
    attempts: int = 2,
    base_delay: float = 1.0,
    retryable_exceptions: tuple[type[BaseException], ...] = (TimeoutError, ConnectionError, OSError),
) -> _T:
    """Reintenta operaciones de red transitorias con backoff exponencial."""
    last_exc: BaseException | None = None
    for attempt in range(1, max(1, attempts) + 1):
        try:
            return fn()
        except retryable_exceptions as exc:
            last_exc = exc
            if attempt >= attempts:
                raise
            time.sleep(base_delay * (2 ** (attempt - 1)))
    assert last_exc is not None
    raise last_exc


def load_inventory(
    inventory_path: Path = INVENTORY_FILE,
    device_filter: str | None = None,
    group_filter: str | None = None,
) -> list[dict[str, Any]]:
    """Carga el inventario YAML y aplica filtros opcionales por nombre o grupo."""
    if not inventory_path.exists():
        raise FileNotFoundError(f"No se encontro el inventario: {inventory_path}")

    with inventory_path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}

    devices: list[dict[str, Any]] = data.get("devices", [])
    if device_filter:
        devices = [d for d in devices if d.get("name") == device_filter]
    if group_filter:
        devices = [d for d in devices if d.get("group") == group_filter]

    for dev in devices:
        dtype = dev.get("device_type")
        if dtype not in VENDOR_COMMANDS:
            supported = ", ".join(VENDOR_COMMANDS.keys())
            raise ValueError(
                f"device_type '{dtype}' no soportado en {dev.get('name')}. "
                f"Soportados: {supported}"
            )
        # Normaliza transporte por defecto para compatibilidad con inventarios previos
        if not dev.get("transport"):
            if dtype == "iosxe_restconf":
                dev["transport"] = "https"
            elif dtype == "iosxe_netconf":
                dev["transport"] = "netconf"
            else:
                dev["transport"] = "ssh"

    return devices


def save_inventory(devices: list[dict[str, Any]], inventory_path: Path = INVENTORY_FILE) -> None:
    """Guarda el inventario actualizado en inventory.yaml de forma atomica."""
    payload = {"devices": devices}
    rendered = yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)
    atomic_write_text(inventory_path, rendered)


def load_vlans_list(vlans_path: Path = VLANS_VARS_FILE) -> list[dict[str, Any]]:
    """Carga la lista declarativa de VLANs desde config_vars/vlans.yaml."""
    if not vlans_path.exists():
        return [{"id": 100, "name": "DATOS_OFICINA"}]
    with vlans_path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    return list(data.get("vlans", []))


def save_vlans_list(vlans: list[dict[str, Any]], vlans_path: Path = VLANS_VARS_FILE) -> None:
    """Guarda la lista declarativa de VLANs de forma atomica."""
    rendered = yaml.safe_dump({"vlans": vlans}, sort_keys=False, allow_unicode=True)
    atomic_write_text(vlans_path, rendered)


def prune_device_backups(device_name: str, keep_last: int = 50) -> int:
    """Retiene solo los ultimos N snapshots (.cfg y sus .diff asociados) de un equipo."""
    if keep_last <= 0:
        return 0
    dev_dir = BACKUPS_DIR / device_name
    if not dev_dir.exists():
        return 0
    cfg_files = sorted(dev_dir.glob("*.cfg"), key=lambda p: p.stat().st_mtime, reverse=True)
    removed = 0
    for old_cfg in cfg_files[keep_last:]:
        old_cfg.unlink(missing_ok=True)
        old_diff = old_cfg.with_suffix(".diff")
        old_diff.unlink(missing_ok=True)
        removed += 1
    return removed


def get_env_credentials(device: dict[str, Any]) -> dict[str, str]:
    """Lee credenciales desde .env sin bloquear esperando input por consola (ideal para UI web)."""
    load_dotenv(BASE_DIR / ".env", override=True)
    prefix = str(device.get("cred_prefix", "NET")).upper()
    return {
        "username": os.getenv(f"{prefix}_USER") or os.getenv("NET_USER") or "",
        "password": os.getenv(f"{prefix}_PASS") or os.getenv("NET_PASS") or "",
        "secret": os.getenv(f"{prefix}_SECRET") or os.getenv("NET_SECRET") or "",
    }


def resolve_credentials(devices: list[dict[str, Any]]) -> dict[str, dict[str, str]]:
    """Resuelve credenciales desde .env o solicita por consola si faltan."""
    load_dotenv(BASE_DIR / ".env")

    prompted_cache: dict[str, dict[str, str]] = {}
    resolved: dict[str, dict[str, str]] = {}

    for dev in devices:
        name = dev["name"]
        prefix = dev.get("cred_prefix", "NET").upper()

        user = os.getenv(f"{prefix}_USER") or os.getenv("NET_USER")
        password = os.getenv(f"{prefix}_PASS") or os.getenv("NET_PASS")
        secret = os.getenv(f"{prefix}_SECRET") or os.getenv("NET_SECRET") or ""

        if not user or not password:
            if prefix not in prompted_cache:
                print(f"\nCredenciales no encontradas en .env para prefijo '{prefix}'.")
                u = user or input(f"Usuario ({prefix}): ").strip()
                p = password or getpass.getpass(f"Password ({prefix}): ")
                prompted_cache[prefix] = {"username": u, "password": p, "secret": secret}
            resolved[name] = prompted_cache[prefix]
        else:
            resolved[name] = {
                "username": user,
                "password": password,
                "secret": secret,
            }

    return resolved


def build_netmiko_params(device: dict[str, Any], creds: dict[str, str]) -> dict[str, Any]:
    """Construye el diccionario de conexion para Netmiko (soporta SSH y Telnet)."""
    dtype = str(device["device_type"])
    transport = str(device.get("transport", "ssh")).strip().lower()

    if transport == "telnet":
        if dtype not in TELNET_DEVICE_TYPE_MAP:
            raise ValueError(f"Telnet no esta soportado para el tipo de equipo '{dtype}'.")
        netmiko_type = TELNET_DEVICE_TYPE_MAP[dtype]
        default_port = 23
    else:
        netmiko_type = dtype
        default_port = 22

    params: dict[str, Any] = {
        "device_type": netmiko_type,
        "host": device["host"],
        "port": int(device.get("port", default_port)),
        "username": creds["username"],
        "password": creds["password"],
        "conn_timeout": 15,
        "banner_timeout": 20,
        "auth_timeout": 20,
    }
    if creds.get("secret"):
        params["secret"] = creds["secret"]
    return params


def render_template(device_type: str, template_name: str, context: dict[str, Any]) -> list[str]:
    """Renderiza una plantilla Jinja2 por fabricante y devuelve lista limpia de comandos."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = env.get_template(f"{device_type}/{template_name}")
    rendered = template.render(**context)
    return [line.strip() for line in rendered.splitlines() if line.strip()]


def safe_save_config(conn: Any, device_type: str) -> str:
    """Guarda la configuracion manejando prompts interactivos de SF300 y Huawei VRP."""
    try:
        return str(conn.save_config())
    except Exception:
        if device_type == "huawei":
            out = conn.send_command_timing("save", strip_prompt=False, strip_command=False)
            if "y/n" in out.lower() or "are you sure" in out.lower():
                out += conn.send_command_timing("y", strip_prompt=False, strip_command=False)
            return str(out)
        if device_type == "cisco_s300":
            out = conn.send_command_timing(
                "copy running-config startup-config",
                strip_prompt=False,
                strip_command=False,
            )
            if "overwrite" in out.lower() or "[y/n]" in out.lower():
                out += conn.send_command_timing("y", strip_prompt=False, strip_command=False)
            return str(out)
        raise


# ---------------------------------------------------------------------------
# Importacion masiva de inventario (CSV y Excel .xlsx sin dependencias obligatorias)
# ---------------------------------------------------------------------------
def build_inventory_csv_template() -> str:
    """Genera una plantilla CSV de ejemplo lista para importar equipos."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["name", "host", "device_type", "transport", "port", "group", "site", "cred_prefix", "verify_ssl"]
    )
    writer.writerow(
        ["sw-piso1-sf300-01", "192.168.10.11", "cisco_s300", "ssh", "22", "acceso", "piso1", "CISCO", "true"]
    )
    writer.writerow(
        ["sw-legado-sf300-02", "192.168.10.12", "cisco_s300", "telnet", "23", "acceso", "piso1", "CISCO", "true"]
    )
    writer.writerow(
        ["sw-core-s5735-01", "192.168.10.21", "huawei", "ssh", "22", "distribucion", "core", "HUAWEI", "true"]
    )
    return buf.getvalue()


def _col_letters_to_index(ref: str) -> int:
    letters = re.sub(r"[^A-Za-z]", "", ref).upper()
    idx = 0
    for ch in letters:
        idx = idx * 26 + (ord(ch) - ord("A") + 1)
    return max(0, idx - 1)


def _read_xlsx_stdlib(raw_bytes: bytes) -> list[dict[str, Any]]:
    """Lee la primera hoja de un archivo .xlsx usando solo zipfile + xml.etree.ElementTree."""
    with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
        shared_strings: list[str] = []
        if "xl/sharedStrings.xml" in zf.namelist():
            ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
            for si in ss_root.iter():
                if si.tag.endswith("}si") or si.tag == "si":
                    parts = [
                        (t.text or "")
                        for t in si.iter()
                        if t.tag.endswith("}t") or t.tag == "t"
                    ]
                    shared_strings.append("".join(parts))

        sheet_candidates = [
            n for n in zf.namelist() if re.match(r"^xl/worksheets/sheet\d+\.xml$", n)
        ]
        if not sheet_candidates:
            raise ValueError("El archivo Excel no contiene hojas de datos validas.")
        sheet_root = ET.fromstring(zf.read(sorted(sheet_candidates)[0]))

        matrix: list[list[str]] = []
        for row_el in sheet_root.iter():
            if not (row_el.tag.endswith("}row") or row_el.tag == "row"):
                continue
            row_cells: dict[int, str] = {}
            max_col = -1
            for cell in row_el:
                if not (cell.tag.endswith("}c") or cell.tag == "c"):
                    continue
                ref = cell.attrib.get("r", "")
                col_idx = _col_letters_to_index(ref) if ref else (max_col + 1)
                max_col = max(max_col, col_idx)
                ctype = cell.attrib.get("t", "")
                val = ""
                if ctype == "inlineStr":
                    val = "".join(
                        (t.text or "")
                        for t in cell.iter()
                        if t.tag.endswith("}t") or t.tag == "t"
                    )
                else:
                    v_el = next(
                        (ch for ch in cell if ch.tag.endswith("}v") or ch.tag == "v"), None
                    )
                    if v_el is not None and v_el.text is not None:
                        raw_v = v_el.text.strip()
                        if ctype == "s" and raw_v.isdigit():
                            s_idx = int(raw_v)
                            val = shared_strings[s_idx] if s_idx < len(shared_strings) else ""
                        elif ctype == "b":
                            val = "true" if raw_v == "1" else "false"
                        else:
                            val = raw_v
                row_cells[col_idx] = val
            if max_col >= 0:
                matrix.append([row_cells.get(i, "") for i in range(max_col + 1)])

    if len(matrix) < 2:
        return []
    headers = [str(h).strip().lower() for h in matrix[0]]
    rows: list[dict[str, Any]] = []
    for raw_row in matrix[1:]:
        if not any(str(v).strip() for v in raw_row):
            continue
        item = {
            headers[i]: (raw_row[i].strip() if i < len(raw_row) else "")
            for i in range(len(headers))
            if headers[i]
        }
        rows.append(item)
    return rows


def parse_inventory_upload(filename: str, raw_bytes: bytes) -> list[dict[str, Any]]:
    """Parsea un archivo CSV o Excel (.xlsx) subido para importacion masiva de equipos."""
    lower = filename.strip().lower()
    if lower.endswith(".xlsx"):
        try:
            import openpyxl  # type: ignore[import-not-found]

            wb = openpyxl.load_workbook(io.BytesIO(raw_bytes), read_only=True, data_only=True)
            try:
                ws = wb.active
                all_rows = list(ws.iter_rows(values_only=True))
            finally:
                wb.close()
            if len(all_rows) < 2:
                return []
            headers = [str(h or "").strip().lower() for h in all_rows[0]]
            parsed: list[dict[str, Any]] = []
            for row in all_rows[1:]:
                if not any(v is not None and str(v).strip() for v in row):
                    continue
                parsed.append(
                    {
                        headers[i]: ("" if i >= len(row) or row[i] is None else str(row[i]).strip())
                        for i in range(len(headers))
                        if headers[i]
                    }
                )
            return parsed
        except (ImportError, KeyError):
            return _read_xlsx_stdlib(raw_bytes)

    if lower.endswith(".csv"):
        text = ""
        for enc in ("utf-8-sig", "utf-8", "latin-1"):
            try:
                text = raw_bytes.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        if not text.strip():
            return []
        sample = text[:2048]
        delimiter = ";" if sample.count(";") > sample.count(",") else ","
        reader = csv.DictReader(io.StringIO(text), delimiter=delimiter)
        parsed_csv: list[dict[str, Any]] = []
        for row in reader:
            clean_row = {
                str(k or "").strip().lower(): str(v or "").strip()
                for k, v in row.items()
                if k is not None and str(k).strip()
            }
            if any(clean_row.values()):
                parsed_csv.append(clean_row)
        return parsed_csv

    raise ValueError("Formato no soportado. Sube un archivo .csv o .xlsx.")


def _parse_bool_cell(val: Any, default: bool = True) -> bool:
    if val is None or str(val).strip() == "":
        return default
    return str(val).strip().lower() in ("1", "true", "yes", "si", "sí", "on")


def validate_bulk_inventory_rows(
    raw_rows: list[dict[str, Any]],
    existing_devices: list[dict[str, Any]],
    *,
    duplicate_policy: str = "skip",
) -> dict[str, Any]:
    """Valida fila por fila un lote importado con DeviceModel y calcula el merge final."""
    existing_by_name = {d["name"]: d for d in existing_devices}
    seen_in_batch: set[str] = set()
    preview_rows: list[dict[str, Any]] = []
    valid_to_apply: list[dict[str, Any]] = []

    new_count = 0
    update_count = 0
    skip_count = 0
    error_count = 0

    for idx, row in enumerate(raw_rows, start=2):
        name = str(row.get("name") or row.get("nombre") or "").strip()
        host = str(row.get("host") or row.get("ip") or "").strip()
        dtype = str(row.get("device_type") or row.get("tipo") or "").strip().lower()
        transport = str(row.get("transport") or row.get("transporte") or "").strip().lower()
        if not transport:
            if dtype == "iosxe_restconf":
                transport = "https"
            elif dtype == "iosxe_netconf":
                transport = "netconf"
            else:
                transport = "ssh"

        raw_port = str(row.get("port") or row.get("puerto") or "").strip()
        try:
            port_val = int(float(raw_port)) if raw_port else default_port_for(dtype, transport)
        except ValueError:
            port_val = -1

        group = str(row.get("group") or row.get("grupo") or "general").strip() or "general"
        site = str(row.get("site") or row.get("sitio") or "principal").strip() or "principal"
        cred_prefix = str(
            row.get("cred_prefix")
            or row.get("prefijo")
            or ("CISCO" if ("cisco" in dtype or "iosxe" in dtype) else "HUAWEI")
        ).strip()
        verify_ssl = _parse_bool_cell(row.get("verify_ssl"), default=True)
        hostkey_verify = _parse_bool_cell(row.get("hostkey_verify"), default=False)

        try:
            model = DeviceModel(
                name=name,
                host=host,
                device_type=dtype,  # type: ignore[arg-type]
                transport=transport,  # type: ignore[arg-type]
                group=group,
                site=site,
                port=port_val,
                cred_prefix=cred_prefix,
                verify_ssl=verify_ssl,
                hostkey_verify=hostkey_verify,
            )
            if model.name in seen_in_batch:
                error_count += 1
                preview_rows.append(
                    {
                        "Fila": idx,
                        "Nombre": model.name,
                        "Host": model.host,
                        "Tipo": model.device_type,
                        "Transporte": model.transport,
                        "Puerto": model.port,
                        "Estado": "ERROR",
                        "Detalle": "Nombre duplicado dentro del archivo importado.",
                    }
                )
                continue
            seen_in_batch.add(model.name)

            dumped = model.model_dump()
            if model.name in existing_by_name:
                if duplicate_policy == "update":
                    update_count += 1
                    valid_to_apply.append(dumped)
                    status_lbl = "ACTUALIZAR"
                    detail = "Sobrescribirá el equipo existente."
                else:
                    skip_count += 1
                    status_lbl = "OMITIR"
                    detail = "Ya existe en inventory.yaml."
            else:
                new_count += 1
                valid_to_apply.append(dumped)
                status_lbl = "NUEVO"
                detail = "Listo para importar."

            preview_rows.append(
                {
                    "Fila": idx,
                    "Nombre": model.name,
                    "Host": model.host,
                    "Tipo": model.device_type,
                    "Transporte": model.transport,
                    "Puerto": model.port,
                    "Estado": status_lbl,
                    "Detalle": detail,
                }
            )
        except ValidationError as verr:
            error_count += 1
            msg = "; ".join(f"{e['loc'][0] if e['loc'] else 'fila'}: {e['msg']}" for e in verr.errors())
            preview_rows.append(
                {
                    "Fila": idx,
                    "Nombre": name or "(vacío)",
                    "Host": host or "(vacío)",
                    "Tipo": dtype or "(vacío)",
                    "Transporte": transport or "-",
                    "Puerto": port_val if port_val > 0 else 0,
                    "Estado": "ERROR",
                    "Detalle": msg,
                }
            )

    # Calcular lista final fusionada
    merged_map = {d["name"]: d for d in existing_devices}
    for dev in valid_to_apply:
        merged_map[dev["name"]] = dev

    return {
        "preview_rows": preview_rows,
        "valid_to_apply": valid_to_apply,
        "merged_devices": list(merged_map.values()),
        "new_count": new_count,
        "update_count": update_count,
        "skip_count": skip_count,
        "error_count": error_count,
    }
