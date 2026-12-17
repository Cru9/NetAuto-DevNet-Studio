"""Modelos de datos estilo YANG usando Pydantic para validacion estricta antes de tocar la red."""

from __future__ import annotations

import ipaddress
import re
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

SupportedDeviceType = Literal[
    "cisco_s300",
    "huawei",
    "iosxe_restconf",
    "iosxe_netconf",
]

SupportedTransport = Literal["ssh", "telnet", "https", "netconf"]

HttpMethod = Literal["GET", "PATCH", "POST", "PUT", "DELETE"]

DEVICE_TYPE_LABELS: dict[str, str] = {
    "cisco_s300": "Cisco SF300 (CLI / Netmiko)",
    "huawei": "Huawei S5735 VRP5 (CLI / Netmiko)",
    "iosxe_restconf": "Cisco IOS-XE (RESTCONF / JSON)",
    "iosxe_netconf": "Cisco IOS-XE (NETCONF / XML)",
}

TRANSPORT_LABELS: dict[str, str] = {
    "ssh": "SSH (cifrado, recomendado)",
    "telnet": "Telnet (sin cifrar, solo legado)",
    "https": "HTTPS (RESTCONF)",
    "netconf": "NETCONF sobre SSH (830)",
}

DEFAULT_PORTS_BY_TYPE: dict[str, int] = {
    "cisco_s300": 22,
    "huawei": 22,
    "iosxe_restconf": 443,
    "iosxe_netconf": 830,
}


def default_port_for(device_type: str, transport: str = "ssh") -> int:
    t = transport.strip().lower()
    if t == "telnet":
        return 23
    if device_type == "iosxe_restconf" or t == "https":
        return 443
    if device_type == "iosxe_netconf" or t == "netconf":
        return 830
    return DEFAULT_PORTS_BY_TYPE.get(device_type, 22)


def normalize_mac_query(raw_query: str) -> str:
    """Normaliza una MAC completa o parcial a hex minuscula sin separadores (4..12 chars)."""
    clean = re.sub(r"[:.\-\s]+", "", raw_query.strip()).lower()
    if len(clean) < 4 or len(clean) > 12 or not re.fullmatch(r"[0-9a-f]+", clean):
        raise ValueError(
            "Ingresa una dirección MAC válida o parcial (mínimo 4 caracteres hexadecimales, "
            "ej. AA:BB:CC:DD:EE:FF, aabb-ccdd-eeff o ee:ff)."
        )
    return clean


def format_mac_colon(raw_mac: str) -> str:
    """Formatea una MAC de 12 hex a AA:BB:CC:DD:EE:FF; si no tiene 12 hex, devuelve limpia."""
    hx = re.sub(r"[^0-9a-fA-F]", "", raw_mac).upper()
    if len(hx) == 12:
        return ":".join(hx[i : i + 2] for i in range(0, 12, 2))
    return raw_mac.strip().upper()


class DeviceModel(BaseModel):
    """Esquema validado de un equipo en inventory.yaml."""

    name: str = Field(..., min_length=2, max_length=64)
    host: str = Field(..., min_length=3, max_length=255)
    device_type: SupportedDeviceType
    transport: SupportedTransport = Field(default="ssh")
    group: str = Field(default="general", min_length=1, max_length=32)
    site: str = Field(default="principal", min_length=1, max_length=32)
    port: int = Field(default=22, ge=1, le=65535)
    cred_prefix: str = Field(default="NET", min_length=1, max_length=32)
    verify_ssl: bool = Field(
        default=True,
        description="Verificar certificado TLS para conexiones RESTCONF HTTPS.",
    )
    hostkey_verify: bool = Field(
        default=False,
        description="Verificar clave SSH del host en conexiones NETCONF.",
    )

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        clean = value.strip()
        if not re.match(r"^[A-Za-z0-9._-]+$", clean):
            raise ValueError(
                "El nombre solo puede usar letras, numeros, puntos, guiones o guion bajo."
            )
        return clean

    @field_validator("host")
    @classmethod
    def validate_host(cls, value: str) -> str:
        clean = value.strip()
        try:
            ipaddress.ip_address(clean)
            return clean
        except ValueError:
            if not re.match(r"^[A-Za-z0-9.-]+$", clean) or "." not in clean:
                raise ValueError(
                    "Host invalido: ingresa una IPv4/IPv6 valida o un hostname FQDN."
                )
            return clean

    @field_validator("transport", mode="before")
    @classmethod
    def normalize_transport(cls, value: object) -> str:
        if value is None or str(value).strip() == "":
            return "ssh"
        return str(value).strip().lower()

    @field_validator("cred_prefix")
    @classmethod
    def validate_cred_prefix(cls, value: str) -> str:
        clean = value.strip().upper()
        if not re.match(r"^[A-Z0-9_]+$", clean):
            raise ValueError(
                "Prefijo de credenciales invalido: usa solo letras, numeros y guion bajo."
            )
        return clean

    @model_validator(mode="after")
    def validate_transport_compatibility(self) -> "DeviceModel":
        if self.device_type in ("cisco_s300", "huawei"):
            if self.transport not in ("ssh", "telnet"):
                raise ValueError(
                    f"El equipo '{self.device_type}' solo soporta transporte 'ssh' o 'telnet'."
                )
        elif self.device_type == "iosxe_restconf":
            if self.transport == "telnet":
                raise ValueError("RESTCONF no soporta Telnet; requiere transporte 'https'.")
            self.transport = "https"
        elif self.device_type == "iosxe_netconf":
            if self.transport == "telnet":
                raise ValueError("NETCONF no soporta Telnet; requiere transporte 'netconf' o 'ssh'.")
            if self.transport not in ("netconf", "ssh"):
                self.transport = "netconf"
        return self


class VlanItem(BaseModel):
    """Equivalente en Python a un leaf/list tipado de un modelo YANG para VLANs."""

    id: int = Field(..., ge=2, le=4094, description="VLAN ID valido (2..4094)")
    name: str = Field(..., min_length=1, max_length=32, description="Nombre sin espacios")

    @field_validator("name")
    @classmethod
    def validate_vlan_name(cls, value: str) -> str:
        clean = value.strip()
        if not re.match(r"^[A-Za-z0-9_-]+$", clean):
            raise ValueError(
                "Nombre de VLAN invalido: usa solo letras, numeros, '-' o '_' (sin espacios)."
            )
        return clean


class VlanIntent(BaseModel):
    """Intent declarativo completo (Source of Truth) validado antes de desplegar."""

    vlans: list[VlanItem] = Field(..., min_length=1)

    @model_validator(mode="after")
    def validate_unique_ids(self) -> "VlanIntent":
        seen: set[int] = set()
        for item in self.vlans:
            if item.id in seen:
                raise ValueError(f"VLAN ID duplicado detectado en el intent: {item.id}")
            seen.add(item.id)
        return self


class RestconfRequestModel(BaseModel):
    """Validacion estricta de peticiones RESTCONF desde el laboratorio."""

    host: str = Field(..., min_length=3, max_length=255)
    port: int = Field(default=443, ge=1, le=65535)
    method: HttpMethod = "GET"
    endpoint: str = Field(..., min_length=1, max_length=512)
    verify_ssl: bool = True

    @field_validator("host")
    @classmethod
    def validate_host(cls, value: str) -> str:
        clean = value.strip()
        if "://" in clean or "/" in clean or " " in clean:
            raise ValueError("Ingresa solo el hostname o IP sin protocolo ni ruta.")
        try:
            ipaddress.ip_address(clean)
            return clean
        except ValueError:
            if not re.match(r"^[A-Za-z0-9.-]+$", clean) or "." not in clean:
                raise ValueError("Host RESTCONF invalido: usa una IP valida o FQDN.")
            return clean

    @field_validator("endpoint")
    @classmethod
    def validate_endpoint(cls, value: str) -> str:
        clean = value.strip()
        if not clean.startswith("/"):
            clean = f"/{clean}"
        if not clean.startswith("/restconf/"):
            raise ValueError("La ruta RESTCONF debe comenzar por '/restconf/'.")
        if ".." in clean or " " in clean:
            raise ValueError("Ruta RESTCONF invalida.")
        return clean


PortMode = Literal["access", "trunk"]
AdminState = Literal["up", "down"]

_UPLINK_PATTERNS = re.compile(
    r"^(po\d+|port-channel\d+|eth-trunk\d+|xgigabitethernet|xge|tengigabit|te\d|sfp|forty)",
    re.IGNORECASE,
)


def is_potential_uplink(interface: str, description: str = "") -> bool:
    """Detecta interfaces que suelen ser uplinks o troncales criticos para exigir doble confirmacion."""
    iface = interface.strip()
    desc = description.strip().lower()
    if _UPLINK_PATTERNS.match(iface):
        return True
    if any(kw in desc for kw in ("uplink", "trunk", "core", "distrib", "fw", "firewall", "wan")):
        return True
    return False


class PortConfigModel(BaseModel):
    """Intent validado para configuracion segura de un puerto fisico en Cisco SF300 o Huawei S5735."""

    interface: str = Field(..., min_length=2, max_length=48)
    mode: PortMode = "access"
    access_vlan: int = Field(default=100, ge=1, le=4094)
    trunk_allowed_vlans: str = Field(default="10,100,200", max_length=128)
    native_vlan: int = Field(default=1, ge=1, le=4094)
    description: str = Field(default="", max_length=64)
    admin_state: AdminState = "up"
    edge_port: bool = Field(
        default=True,
        description="Habilita STP PortFast (SF300) / edged-port (Huawei) en puertos access.",
    )

    @field_validator("interface")
    @classmethod
    def validate_interface(cls, value: str) -> str:
        clean = value.strip()
        if not re.match(r"^[A-Za-z][A-Za-z0-9/.\-_]{1,47}$", clean):
            raise ValueError(
                "Nombre de interfaz invalido (ej. gi1/0/12, GE0/0/12, GigabitEthernet0/0/12)."
            )
        return clean

    @field_validator("description")
    @classmethod
    def validate_description(cls, value: str) -> str:
        clean = value.strip()
        if clean and not re.match(r"^[A-Za-z0-9._\-/: ]+$", clean):
            raise ValueError(
                "La descripcion solo permite letras, numeros, espacios y los simbolos . _ - / :"
            )
        return clean

    @field_validator("trunk_allowed_vlans")
    @classmethod
    def validate_trunk_vlans(cls, value: str) -> str:
        clean = value.strip().replace(" ", "")
        if not clean:
            return ""
        parts = clean.split(",")
        for part in parts:
            if "-" in part:
                bounds = part.split("-")
                if len(bounds) != 2 or not all(b.isdigit() for b in bounds):
                    raise ValueError(f"Rango de VLAN invalido en trunk: '{part}'")
                lo, hi = int(bounds[0]), int(bounds[1])
                if not (1 <= lo <= hi <= 4094):
                    raise ValueError(f"Rango de VLAN fuera de 1..4094: '{part}'")
            else:
                if not part.isdigit() or not (1 <= int(part) <= 4094):
                    raise ValueError(f"VLAN invalida en trunk: '{part}'")
        return clean

    @model_validator(mode="after")
    def validate_mode_fields(self) -> "PortConfigModel":
        if self.mode == "trunk" and not self.trunk_allowed_vlans:
            raise ValueError("En modo trunk debes especificar al menos una VLAN permitida (ej. 10,100,200).")
        return self

    def huawei_trunk_vlans_expr(self) -> str:
        """Convierte '10,100-105,200' a sintaxis Huawei VRP '10 100 to 105 200'."""
        tokens: list[str] = []
        for part in self.trunk_allowed_vlans.split(","):
            if not part:
                continue
            if "-" in part:
                lo, hi = part.split("-")
                tokens.append(f"{lo} to {hi}")
            else:
                tokens.append(part)
        return " ".join(tokens)

