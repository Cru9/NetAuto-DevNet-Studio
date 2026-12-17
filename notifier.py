"""Notificaciones por Telegram y configuracion persistente de automatizacion/alertas."""

from __future__ import annotations

import html
import json
import os
from pathlib import Path
from typing import Any

import requests

from audit_logger import log_event
from net_utils import LOGS_DIR, atomic_write_text

AUTOMATION_CONFIG_FILE = LOGS_DIR / "automation_config.json"

DEFAULT_AUTOMATION_CONFIG: dict[str, Any] = {
    "scheduler": {
        "enabled": False,
        "mode": "interval",  # "interval" | "daily"
        "interval_hours": 24,
        "daily_time": "02:00",
        "max_workers": 5,
        "last_run_at": "",
        "last_status": "",
        "last_summary": "",
    },
    "telegram": {
        "enabled": False,
        "bot_token": "",
        "chat_id": "",
        "alert_on_drift": True,
        "alert_on_backup_error": True,
        "alert_on_deploy": True,
    },
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_automation_config(config_path: Path = AUTOMATION_CONFIG_FILE) -> dict[str, Any]:
    """Carga la configuracion de programacion y Telegram desde logs/automation_config.json + env."""
    cfg = _deep_merge(DEFAULT_AUTOMATION_CONFIG, {})
    if config_path.exists():
        try:
            loaded = json.loads(config_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                cfg = _deep_merge(cfg, loaded)
        except Exception:
            pass

    # Fallback a variables de entorno si no se guardaron en el archivo local
    if not cfg["telegram"].get("bot_token") and os.getenv("TELEGRAM_BOT_TOKEN"):
        cfg["telegram"]["bot_token"] = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    if not cfg["telegram"].get("chat_id") and os.getenv("TELEGRAM_CHAT_ID"):
        cfg["telegram"]["chat_id"] = os.getenv("TELEGRAM_CHAT_ID", "").strip()
    return cfg


def save_automation_config(
    cfg: dict[str, Any],
    config_path: Path = AUTOMATION_CONFIG_FILE,
) -> None:
    """Guarda de forma atomica la configuracion de automatizacion y Telegram."""
    merged = _deep_merge(DEFAULT_AUTOMATION_CONFIG, cfg)
    atomic_write_text(config_path, json.dumps(merged, indent=2, ensure_ascii=False))


def send_telegram_alert(
    message: str,
    *,
    title: str = "NetAuto DevNet Studio",
    level: str = "info",
    bot_token: str = "",
    chat_id: str = "",
    actor: str = "system",
    config_path: Path = AUTOMATION_CONFIG_FILE,
    log_result: bool = True,
) -> dict[str, Any]:
    """Envia una alerta formateada por Telegram Bot API (HTTPS)."""
    cfg = load_automation_config(config_path)["telegram"]
    token = (bot_token or cfg.get("bot_token") or "").strip()
    target_chat = (chat_id or cfg.get("chat_id") or "").strip()

    if not token or not target_chat:
        return {
            "ok": False,
            "message": "Falta configurar Bot Token o Chat ID de Telegram.",
        }

    prefix_map = {
        "critical": "[CRÍTICO]",
        "warning": "[ALERTA]",
        "success": "[OK]",
        "info": "[INFO]",
    }
    tag = prefix_map.get(level.lower(), "[INFO]")
    safe_title = html.escape(title)
    safe_body = html.escape(message)
    payload_text = f"<b>{tag} {safe_title}</b>\n\n{safe_body}"
    # Limite oficial de Telegram: 4096 caracteres
    if len(payload_text) > 4000:
        payload_text = payload_text[:3990] + "\n... (truncado)"

    url = f"https://api.telegram.org/bot{token}/sendMessage"
    try:
        resp = requests.post(
            url,
            json={
                "chat_id": target_chat,
                "text": payload_text,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            },
            timeout=10,
        )
        if not resp.ok:
            err_detail = f"HTTP {resp.status_code}: {resp.text[:200]}"
            if log_result:
                log_event(
                    action="telegram_alert",
                    device="telegram",
                    device_type="notification",
                    protocol="HTTPS / Telegram Bot API",
                    status="ERROR",
                    message=err_detail,
                    actor=actor,
                )
            return {"ok": False, "message": err_detail}

        if log_result:
            log_event(
                action="telegram_alert",
                device="telegram",
                device_type="notification",
                protocol="HTTPS / Telegram Bot API",
                status="OK",
                message=f"Alerta enviada a Telegram: {title}",
                actor=actor,
            )
        return {"ok": True, "message": "Mensaje enviado correctamente por Telegram."}
    except Exception as exc:
        err_msg = str(exc)
        if log_result:
            log_event(
                action="telegram_alert",
                device="telegram",
                device_type="notification",
                protocol="HTTPS / Telegram Bot API",
                status="ERROR",
                message=err_msg,
                actor=actor,
            )
        return {"ok": False, "message": err_msg}
