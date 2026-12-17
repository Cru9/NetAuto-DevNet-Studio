"""Generador de entorno Demo / Laboratorio para evaluacion y ejercicios en GitHub.

Se activa unicamente con NETAUTO_DEMO_MODE=true o ejecutando `python seed_demo.py`.
Nunca crea credenciales por defecto en modo Produccion normal.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from audit_logger import AUDIT_DB_FILE, init_audit_db, log_event, query_audit_events
from net_utils import BACKUPS_DIR, atomic_write_text
from user_store import (
    ALL_PERMISSIONS,
    ROLE_PRESET_PERMISSIONS,
    USERS_DB_FILE,
    create_user,
    init_users_db,
    list_users,
)

DEMO_ACCOUNTS: tuple[dict[str, Any], ...] = (
    {
        "username": "admin",
        "full_name": "Admin DevNet Demo",
        "email": "admin@devnet-demo.local",
        "password": "DevNet#Demo2026",
        "role": "admin",
        "permissions": list(ALL_PERMISSIONS),
    },
    {
        "username": "operador",
        "full_name": "Operador NOC Demo",
        "email": "noc@devnet-demo.local",
        "password": "DevNet#Oper2026",
        "role": "operator",
        "permissions": list(ROLE_PRESET_PERMISSIONS["operator"]),
    },
    {
        "username": "auditor",
        "full_name": "Auditor Lectura Demo",
        "email": "auditor@devnet-demo.local",
        "password": "DevNet#View2026",
        "role": "viewer",
        "permissions": list(ROLE_PRESET_PERMISSIONS["viewer"]),
    },
)

_DEMO_CONFIGS: dict[str, tuple[str, str]] = {
    "sw-acceso-sf300-01": (
        # Snapshot anterior
        "! Cisco SF300 - sw-acceso-sf300-01\n"
        "hostname sw-acceso-sf300-01\n"
        "ip ssh server\n"
        "ip ssh password-auth\n"
        "no ip telnet server\n"
        "no ip http server\n"
        "sntp server 192.168.10.2\n"
        "logging host 192.168.10.3\n"
        "banner login ^Acceso restringido a personal autorizado^\n"
        "vlan database\n"
        "vlan 10,100\n"
        "exit\n"
        "interface vlan 10\n"
        " name GESTION\n"
        "exit\n"
        "interface vlan 100\n"
        " name DATOS_OFICINA\n"
        "exit\n",
        # Snapshot actual (con VLAN 200 agregada para demostrar Diff)
        "! Cisco SF300 - sw-acceso-sf300-01\n"
        "hostname sw-acceso-sf300-01\n"
        "ip ssh server\n"
        "ip ssh password-auth\n"
        "no ip telnet server\n"
        "no ip http server\n"
        "sntp server 192.168.10.2\n"
        "logging host 192.168.10.3\n"
        "banner login ^Acceso restringido a personal autorizado^\n"
        "vlan database\n"
        "vlan 10,100,200\n"
        "exit\n"
        "interface vlan 10\n"
        " name GESTION\n"
        "exit\n"
        "interface vlan 100\n"
        " name DATOS_OFICINA\n"
        "exit\n"
        "interface vlan 200\n"
        " name VOZ_IP\n"
        "exit\n",
    ),
    "sw-legado-sf300-02": (
        # Equipo legado intencionalmente con debilidades de hardening para ejercicios
        "! Cisco SF300 Legado - sw-legado-sf300-02\n"
        "hostname sw-legado-sf300-02\n"
        "ip telnet server\n"
        "ip http server\n"
        "snmp-server community public ro\n"
        "vlan database\n"
        "vlan 10,100\n"
        "exit\n"
        "interface vlan 10\n"
        " name GESTION\n"
        "exit\n",
        "! Cisco SF300 Legado - sw-legado-sf300-02\n"
        "hostname sw-legado-sf300-02\n"
        "ip telnet server\n"
        "ip http server\n"
        "snmp-server community public ro\n"
        "vlan database\n"
        "vlan 10,100,300\n"
        "exit\n"
        "interface vlan 10\n"
        " name GESTION\n"
        "exit\n"
        "interface vlan 300\n"
        " name INVITADOS\n"
        "exit\n",
    ),
    "sw-distribucion-s5735-01": (
        "# Huawei S5735 VRP5 - sw-distribucion-s5735-01\n"
        "sysname sw-distribucion-s5735-01\n"
        "stelnet server enable\n"
        "undo telnet server enable\n"
        "undo http server enable\n"
        "aaa\n"
        " authentication-mode aaa\n"
        "ntp-service unicast-server 192.168.10.2\n"
        "info-center loghost 192.168.10.3\n"
        "header login information \"Uso exclusivo de administracion de red\"\n"
        "vlan batch 10 100\n"
        "vlan 10\n"
        " description GESTION\n"
        "quit\n"
        "vlan 100\n"
        " description DATOS_OFICINA\n"
        "quit\n",
        "# Huawei S5735 VRP5 - sw-distribucion-s5735-01\n"
        "sysname sw-distribucion-s5735-01\n"
        "stelnet server enable\n"
        "undo telnet server enable\n"
        "undo http server enable\n"
        "aaa\n"
        " authentication-mode aaa\n"
        "ntp-service unicast-server 192.168.10.2\n"
        "info-center loghost 192.168.10.3\n"
        "header login information \"Uso exclusivo de administracion de red\"\n"
        "vlan batch 10 100 200\n"
        "vlan 10\n"
        " description GESTION\n"
        "quit\n"
        "vlan 100\n"
        " description DATOS_OFICINA\n"
        "quit\n"
        "vlan 200\n"
        " description VOZ_IP\n"
        "quit\n",
    ),
    "rtr-devnet-iosxe-01": (
        '{\n'
        '  "Cisco-IOS-XE-native:native": {\n'
        '    "hostname": "rtr-devnet-iosxe-01",\n'
        '    "version": "17.9",\n'
        '    "ntp": {"server": [{"ip": "192.168.10.2"}]},\n'
        '    "logging": {"host": [{"ipv4": "192.168.10.3"}]},\n'
        '    "banner": {"login": {"banner": "Acceso autorizado"}},\n'
        '    "aaa": {"new-model": [null]},\n'
        '    "vlan": {\n'
        '      "Cisco-IOS-XE-vlan:vlan-list": [\n'
        '        {"id": 10, "name": "GESTION"},\n'
        '        {"id": 100, "name": "DATOS_OFICINA"}\n'
        '      ]\n'
        '    }\n'
        '  }\n'
        '}\n',
        '{\n'
        '  "Cisco-IOS-XE-native:native": {\n'
        '    "hostname": "rtr-devnet-iosxe-01",\n'
        '    "version": "17.9",\n'
        '    "ntp": {"server": [{"ip": "192.168.10.2"}]},\n'
        '    "logging": {"host": [{"ipv4": "192.168.10.3"}]},\n'
        '    "banner": {"login": {"banner": "Acceso autorizado"}},\n'
        '    "aaa": {"new-model": [null]},\n'
        '    "vlan": {\n'
        '      "Cisco-IOS-XE-vlan:vlan-list": [\n'
        '        {"id": 10, "name": "GESTION"},\n'
        '        {"id": 100, "name": "DATOS_OFICINA"},\n'
        '        {"id": 200, "name": "VOZ_IP"}\n'
        '      ]\n'
        '    }\n'
        '  }\n'
        '}\n',
    ),
}


def is_demo_mode() -> bool:
    """Devuelve True cuando NETAUTO_DEMO_MODE=true esta activo."""
    return os.getenv("NETAUTO_DEMO_MODE", "").strip().lower() in ("1", "true", "yes", "on")


def ensure_demo_environment(
    *,
    users_db: Path | None = None,
    audit_db: Path | None = None,
    backups_dir: Path | None = None,
    force_refresh_backups: bool = False,
) -> dict[str, Any]:
    """Inicializa usuarios demo, backups de muestra y eventos SQLite de forma idempotente."""
    u_db = users_db or USERS_DB_FILE
    a_db = audit_db or AUDIT_DB_FILE
    b_dir = backups_dir or BACKUPS_DIR

    init_users_db(u_db)
    init_audit_db(a_db)

    existing_usernames = {u["username"] for u in list_users(u_db)}
    created_users = 0
    for acc in DEMO_ACCOUNTS:
        if acc["username"] not in existing_usernames:
            create_user(
                username=acc["username"],
                full_name=acc["full_name"],
                email=acc["email"],
                password=acc["password"],
                role=acc["role"],
                permissions=acc["permissions"],
                must_change_password=False,
                created_by="demo_seed",
                db_path=u_db,
                audit=False,
            )
            created_users += 1

    created_backups = 0
    latest_dir = b_dir / "latest"
    latest_dir.mkdir(parents=True, exist_ok=True)
    for dev_name, (cfg_old, cfg_new) in _DEMO_CONFIGS.items():
        dev_dir = b_dir / dev_name
        if force_refresh_backups or not dev_dir.exists() or not list(dev_dir.glob("*.cfg")):
            dev_dir.mkdir(parents=True, exist_ok=True)
            atomic_write_text(dev_dir / "2026-12-10_02-00-00.cfg", cfg_old)
            atomic_write_text(dev_dir / "2026-12-16_02-00-00.cfg", cfg_new)
            atomic_write_text(latest_dir / f"{dev_name}.cfg", cfg_new)
            created_backups += 1

    created_events = 0
    existing_drift = query_audit_events(limit=1, action="config_drift", db_path=a_db)
    if not existing_drift:
        sample_events = [
            ("backup", "sw-acceso-sf300-01", "cisco_s300", "SSH / Netmiko", "OK", 380, "Sin cambios", "Backup programado completado"),
            ("backup", "sw-distribucion-s5735-01", "huawei", "SSH / Netmiko", "OK", 410, "Sin cambios", "Backup programado completado"),
            ("backup", "rtr-devnet-iosxe-01", "iosxe_restconf", "HTTPS / RESTCONF (YANG + JSON)", "OK", 290, "Sin cambios", "Snapshot YANG/JSON guardado"),
            ("audit", "sw-acceso-sf300-01", "cisco_s300", "SSH / Netmiko", "OK", 520, "", "Auditoria completada (3 VLANs detectadas)"),
            ("deploy_vlans", "sw-distribucion-s5735-01", "huawei", "SSH / Netmiko", "OK", 1120, "4 lineas cambiadas", "VLAN 200 (VOZ_IP) aplicada y verificada con TextFSM"),
            ("configure_port", "sw-acceso-sf300-01", "cisco_s300", "SSH / Netmiko", "OK", 640, "2 lineas cambiadas", "Puerto gi1/0/12 configurado (ACCESS, VLAN 100, UP)"),
            ("mac_search", "global", "noc", "Multivendor", "OK", 710, "", "Busqueda MAC 'AA:BB:CC:DD:EE:FF': 1 coincidencia en 4 switches"),
            ("compliance_audit", "fleet", "noc", "Hardening Baseline", "OK", 95, "", "Auditoria de cumplimiento: promedio 81.2% (3 cumplen, 1 critico)"),
            (
                "config_drift",
                "sw-legado-sf300-02",
                "cisco_s300",
                "Telnet / Netmiko (sin cifrar)",
                "ERROR",
                450,
                "4 lineas cambiadas (Drift)",
                "Configuration Drift detectado: VLAN 300 agregada fuera de la plataforma",
            ),
        ]
        for act, dev, dtype, proto, st_val, dur, diff_s, msg in sample_events:
            extra_details: dict[str, Any] = {}
            if act == "config_drift":
                extra_details["diff"] = (
                    "--- backup_anterior\n"
                    "+++ 2026-12-16_02-00-00.cfg\n"
                    "@@ -5,4 +5,7 @@\n"
                    "-vlan 10,100\n"
                    "+vlan 10,100,300\n"
                    "+interface vlan 300\n"
                    "+ name INVITADOS\n"
                    "+exit"
                )
            log_event(
                action=act,
                device=dev,
                device_type=dtype,
                protocol=proto,
                status=st_val,
                message=msg,
                actor="admin",
                simulate=False,
                duration_ms=dur,
                diff_summary=diff_s,
                details=extra_details,
                db_path=a_db,
            )
            created_events += 1

    return {
        "created_users": created_users,
        "created_backups": created_backups,
        "created_events": created_events,
    }


if __name__ == "__main__":
    import sys

    force_bk = "--force-backups" in sys.argv
    summary = ensure_demo_environment(force_refresh_backups=force_bk)
    print(
        f"Entorno Demo listo -> usuarios creados: {summary['created_users']}, "
        f"backups creados: {summary['created_backups']}, eventos creados: {summary['created_events']}"
    )
    print("Credenciales Demo Admin: admin / DevNet#Demo2026")
