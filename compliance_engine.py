"""Motor de auditoria de cumplimiento y hardening (%) multivendor."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

from audit_logger import log_event
from drivers import get_protocol_name, run_backup
from net_utils import BACKUPS_DIR


def _rule_result(
    rule_id: str,
    title: str,
    severity: str,
    passed: bool,
    evidence: str,
    remediation: str,
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "Control": title,
        "Severidad": severity,
        "Estado": "PASS" if passed else "FAIL",
        "passed": passed,
        "Evidencia": evidence,
        "Remediación": "" if passed else remediation,
    }


def evaluate_device_compliance(
    device: dict[str, Any],
    config_text: str | None,
) -> dict[str, Any]:
    """Evalua 8 controles clave de hardening sobre la configuracion de un equipo."""
    name = device["name"]
    dtype = device["device_type"]
    transport = str(device.get("transport", "ssh")).strip().lower()
    protocol = get_protocol_name(dtype, transport)

    if not config_text or not config_text.strip():
        return {
            "device": name,
            "host": device["host"],
            "device_type": dtype,
            "protocol": protocol,
            "site": device.get("site", ""),
            "has_config": False,
            "score_pct": 0.0,
            "passed_count": 0,
            "total_rules": 8,
            "grade": "Sin backup",
            "checks": [],
        }

    cfg = config_text
    cfg_low = cfg.lower()
    checks: list[dict[str, Any]] = []

    # 1. SSH / transporte cifrado habilitado
    if dtype == "cisco_s300":
        ssh_ok = bool(re.search(r"^\s*ip\s+ssh\s+server\b", cfg_low, re.M))
        ssh_rem = "Ejecuta: `ip ssh server` e `ip ssh password-auth`."
    elif dtype == "huawei":
        ssh_ok = bool(re.search(r"^\s*stelnet\s+server\s+enable\b", cfg_low, re.M))
        ssh_rem = "Ejecuta: `stelnet server enable` y configura `protocol inbound ssh` en VTY."
    else:
        ssh_ok = True
        ssh_rem = "Verifica que HTTPS/SSH:830 este activo."
    checks.append(
        _rule_result(
            "SSH_ENABLED",
            "Acceso cifrado (SSH/HTTPS) habilitado",
            "Alta",
            ssh_ok,
            "Servicio cifrado detectado" if ssh_ok else "No se detectó SSH habilitado",
            ssh_rem,
        )
    )

    # 2. Telnet deshabilitado (tanto en inventario como en configuracion)
    telnet_in_cfg = bool(
        re.search(r"^\s*(ip\s+telnet\s+server|telnet\s+server\s+enable)\b", cfg_low, re.M)
    ) and not bool(
        re.search(r"^\s*(no\s+ip\s+telnet\s+server|undo\s+telnet\s+server\s+enable)\b", cfg_low, re.M)
    )
    telnet_ok = (transport != "telnet") and (not telnet_in_cfg)
    checks.append(
        _rule_result(
            "TELNET_DISABLED",
            "Telnet inseguro deshabilitado",
            "Alta",
            telnet_ok,
            "Sin Telnet activo"
            if telnet_ok
            else ("Equipo gestionado vía Telnet" if transport == "telnet" else "Telnet habilitado en config"),
            "Desactiva Telnet (`no ip telnet server` / `undo telnet server enable`) y migra a SSH.",
        )
    )

    # 3. HTTP sin cifrar deshabilitado
    http_enabled = bool(
        re.search(r"^\s*(ip\s+http\s+server|http\s+server\s+enable)\b", cfg_low, re.M)
    ) and not bool(
        re.search(r"^\s*(no\s+ip\s+http\s+server|undo\s+http\s+server\s+enable)\b", cfg_low, re.M)
    )
    checks.append(
        _rule_result(
            "HTTP_DISABLED",
            "Servidor web HTTP sin cifrar deshabilitado",
            "Alta",
            not http_enabled,
            "HTTP sin cifrar no activo" if not http_enabled else "HTTP plano detectado en running-config",
            "Desactiva HTTP (`no ip http server` / `undo http server enable`) y usa solo HTTPS.",
        )
    )

    # 4. Sin comunidades SNMP por defecto (public / private)
    snmp_default = bool(
        re.search(r"snmp[- ]?(server|agent).*\b(public|private)\b", cfg_low)
    )
    checks.append(
        _rule_result(
            "SNMP_NO_DEFAULT",
            "Sin comunidades SNMP por defecto (public/private)",
            "Alta",
            not snmp_default,
            "No se detectaron comunidades por defecto" if not snmp_default else "Comunidad 'public' o 'private' expuesta",
            "Elimina comunidades `public`/`private` y migra a SNMPv3 con autenticación y cifrado.",
        )
    )

    # 5. Autenticacion AAA / password-auth
    aaa_ok = bool(
        re.search(r"\b(aaa\s+new-model|authentication-mode\s+aaa|ip\s+ssh\s+password-auth|local-user)\b", cfg_low)
    )
    checks.append(
        _rule_result(
            "AAA_AUTH",
            "Autenticación estructurada (AAA / usuarios locales)",
            "Media",
            aaa_ok,
            "Configuración AAA/autenticación presente" if aaa_ok else "No se detectó configuración AAA explícita",
            "Configura AAA (`authentication-mode aaa` en VTY o servidor RADIUS/TACACS+).",
        )
    )

    # 6. Sincronizacion NTP / SNTP
    ntp_ok = bool(re.search(r"^\s*(sntp\s+server|ntp-service\s+unicast-server|ntp\s+server)\b", cfg_low, re.M))
    checks.append(
        _rule_result(
            "NTP_SYNC",
            "Sincronización horaria NTP / SNTP",
            "Media",
            ntp_ok,
            "Servidor NTP/SNTP configurado" if ntp_ok else "Sin servidor NTP/SNTP detectado",
            "Configura tu servidor NTP corporativo (`sntp server <IP>` / `ntp-service unicast-server <IP>`).",
        )
    )

    # 7. Syslog remoto
    syslog_ok = bool(
        re.search(r"^\s*(logging\s+host|logging\s+\d+\.\d+|info-center\s+loghost)\b", cfg_low, re.M)
    )
    checks.append(
        _rule_result(
            "SYSLOG_REMOTE",
            "Registro centralizado en Syslog remoto",
            "Media",
            syslog_ok,
            "Servidor Syslog remoto configurado" if syslog_ok else "Sin envío a Syslog remoto",
            "Configura Syslog central (`logging host <IP>` / `info-center loghost <IP>`).",
        )
    )

    # 8. Banner legal de acceso
    banner_ok = bool(re.search(r"^\s*(banner\s+(login|motd)|header\s+(login|shell))\b", cfg_low, re.M))
    checks.append(
        _rule_result(
            "LOGIN_BANNER",
            "Banner legal de acceso autorizado",
            "Baja",
            banner_ok,
            "Banner de acceso detectado" if banner_ok else "Sin banner legal de advertencia",
            "Agrega un banner institucional (`banner login` / `header login information`).",
        )
    )

    passed_count = sum(1 for c in checks if c["passed"])
    total_rules = len(checks)
    score_pct = round((passed_count / total_rules) * 100.0, 1)
    if score_pct >= 85.0:
        grade = "Cumple"
    elif score_pct >= 60.0:
        grade = "Atención"
    else:
        grade = "Crítico"

    return {
        "device": name,
        "host": device["host"],
        "device_type": dtype,
        "protocol": protocol,
        "site": device.get("site", ""),
        "has_config": True,
        "score_pct": score_pct,
        "passed_count": passed_count,
        "total_rules": total_rules,
        "grade": grade,
        "checks": checks,
    }


def evaluate_fleet_compliance(
    devices: list[dict[str, Any]],
    *,
    fetch_live: bool = False,
    creds_provider: Callable[[dict[str, Any]], dict[str, str]] | None = None,
    actor: str = "",
    log_result: bool = True,
) -> dict[str, Any]:
    """Evalua el hardening de todos los equipos usando el ultimo backup o descargando config en vivo."""
    device_reports: list[dict[str, Any]] = []

    for dev in devices:
        cfg_text: str | None = None
        if fetch_live and creds_provider is not None:
            bk = run_backup(dev, creds_provider(dev), actor=actor, log_action=True)
            if bk["ok"]:
                cfg_text = bk["config"]
        else:
            latest_path = BACKUPS_DIR / "latest" / f"{dev['name']}.cfg"
            if latest_path.exists():
                cfg_text = latest_path.read_text(encoding="utf-8")

        device_reports.append(evaluate_device_compliance(dev, cfg_text))

    evaluated = [r for r in device_reports if r["has_config"]]
    avg_score = (
        round(sum(r["score_pct"] for r in evaluated) / len(evaluated), 1) if evaluated else 0.0
    )
    compliant_count = sum(1 for r in evaluated if r["score_pct"] >= 85.0)
    critical_count = sum(1 for r in evaluated if r["score_pct"] < 60.0)
    missing_backup = len(device_reports) - len(evaluated)

    if log_result and devices:
        log_event(
            action="compliance_audit",
            device="fleet",
            device_type="noc",
            protocol="Hardening Baseline",
            status="OK",
            message=(
                f"Auditoria de cumplimiento: promedio {avg_score}% "
                f"({compliant_count} cumplen, {critical_count} criticos, {missing_backup} sin backup)"
            ),
            actor=actor,
            simulate=False,
            details={"avg_score": avg_score, "evaluated": len(evaluated)},
        )

    return {
        "devices": device_reports,
        "avg_score": avg_score,
        "evaluated_count": len(evaluated),
        "compliant_count": compliant_count,
        "critical_count": critical_count,
        "missing_backup_count": missing_backup,
    }
