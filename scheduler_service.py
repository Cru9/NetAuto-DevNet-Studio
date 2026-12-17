"""Programador de backups automaticos en segundo plano con deteccion de Configuration Drift y alertas Telegram."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from audit_logger import log_event
from drivers import run_backups_concurrent
from net_utils import get_env_credentials, load_inventory
from notifier import (
    AUTOMATION_CONFIG_FILE,
    load_automation_config,
    save_automation_config,
    send_telegram_alert,
)


def run_backup_and_drift_cycle(
    *,
    devices: list[dict[str, Any]] | None = None,
    creds_provider: Callable[[dict[str, Any]], dict[str, str]] | None = None,
    actor: str = "scheduler",
    notify_telegram: bool = True,
    config_path: Path = AUTOMATION_CONFIG_FILE,
) -> dict[str, Any]:
    """Ejecuta backups paralelos, detecta cambios no autorizados (Drift) y notifica por Telegram."""
    cfg = load_automation_config(config_path)
    sched_cfg = cfg["scheduler"]
    tg_cfg = cfg["telegram"]

    target_devices = devices if devices is not None else load_inventory()
    provider = creds_provider or get_env_credentials
    workers = int(sched_cfg.get("max_workers", 5))

    results = run_backups_concurrent(
        target_devices,
        creds_provider=provider,
        max_workers=workers,
        actor=actor,
    )

    drift_items: list[dict[str, Any]] = []
    failed_items: list[dict[str, Any]] = []
    ok_count = 0

    for res in results:
        if res["ok"]:
            ok_count += 1
            if int(res.get("changed_lines", 0)) > 0 and res.get("diff"):
                drift_items.append(res)
                log_event(
                    action="config_drift",
                    device=res["device"],
                    device_type=res["device_type"],
                    protocol=res["protocol"],
                    status="ERROR",
                    message=(
                        f"Configuration Drift detectado: {res['changed_lines']} línea(s) "
                        f"modificadas respecto al último snapshot"
                    ),
                    actor=actor,
                    simulate=False,
                    diff_summary=f"{res['changed_lines']} lineas cambiadas (Drift)",
                    details={
                        "file": res.get("file", ""),
                        "changed_lines": res["changed_lines"],
                        "diff": res["diff"][:8000],
                    },
                )
        else:
            failed_items.append(res)

    now_iso = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    summary = (
        f"Backups OK: {ok_count}/{len(results)} · "
        f"Drift detectado: {len(drift_items)} · Errores: {len(failed_items)}"
    )

    cfg["scheduler"]["last_run_at"] = now_iso
    cfg["scheduler"]["last_status"] = "OK" if (not failed_items and not drift_items) else "ALERT"
    cfg["scheduler"]["last_summary"] = summary
    save_automation_config(cfg, config_path)

    telegram_sent: list[str] = []
    if notify_telegram and tg_cfg.get("enabled") and tg_cfg.get("bot_token") and tg_cfg.get("chat_id"):
        if drift_items and tg_cfg.get("alert_on_drift", True):
            lines = [
                f"Se detectaron cambios de configuración en {len(drift_items)} equipo(s) ({now_str}):"
                for now_str in [now_iso]
            ]
            for d in drift_items:
                snippet = "\n".join(d["diff"].splitlines()[:12])
                lines.append(f"\n• {d['device']} ({d['changed_lines']} líneas):\n{snippet}")
            tg_res = send_telegram_alert(
                "\n".join(lines),
                title="Configuration Drift detectado",
                level="warning",
                actor=actor,
                config_path=config_path,
            )
            if tg_res["ok"]:
                telegram_sent.append("drift")

        if failed_items and tg_cfg.get("alert_on_backup_error", True):
            err_lines = [f"Falló el backup programado en {len(failed_items)} equipo(s) ({now_iso}):"]
            for f in failed_items:
                err_lines.append(f"• {f['device']}: {f['message'][:160]}")
            tg_res = send_telegram_alert(
                "\n".join(err_lines),
                title="Error en backup programado",
                level="critical",
                actor=actor,
                config_path=config_path,
            )
            if tg_res["ok"]:
                telegram_sent.append("backup_error")

    return {
        "ran_at": now_iso,
        "total": len(results),
        "ok_count": ok_count,
        "drift_count": len(drift_items),
        "error_count": len(failed_items),
        "drift_items": drift_items,
        "failed_items": failed_items,
        "results": results,
        "summary": summary,
        "telegram_sent": telegram_sent,
    }


class BackgroundBackupScheduler:
    """Hilo demonio singleton que revisa cada 30s si corresponde ejecutar el ciclo de backup + drift."""

    def __init__(self, config_path: Path = AUTOMATION_CONFIG_FILE) -> None:
        self._config_path = config_path
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._last_daily_date: str = ""

    def ensure_started(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._loop,
                name="netauto-backup-scheduler",
                daemon=True,
            )
            self._thread.start()

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _should_run_now(self, sched_cfg: dict[str, Any], now: datetime) -> bool:
        if not sched_cfg.get("enabled"):
            return False
        mode = str(sched_cfg.get("mode", "interval"))
        last_str = str(sched_cfg.get("last_run_at") or "").strip()

        if mode == "daily":
            target_hm = str(sched_cfg.get("daily_time", "02:00")).strip()
            today_str = now.strftime("%Y-%m-%d")
            if now.strftime("%H:%M") == target_hm and self._last_daily_date != today_str:
                if not last_str.startswith(today_str):
                    self._last_daily_date = today_str
                    return True
            return False

        # mode == "interval"
        interval_hours = max(1, int(sched_cfg.get("interval_hours", 24)))
        if not last_str:
            return True
        try:
            last_dt = datetime.strptime(last_str, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return True
        return now >= (last_dt + timedelta(hours=interval_hours))

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                cfg = load_automation_config(self._config_path)
                if self._should_run_now(cfg["scheduler"], datetime.now()):
                    run_backup_and_drift_cycle(
                        actor="scheduler",
                        notify_telegram=True,
                        config_path=self._config_path,
                    )
            except Exception:
                pass
            self._stop_event.wait(30.0)


_SCHEDULER_SINGLETON: BackgroundBackupScheduler | None = None
_SINGLETON_LOCK = threading.Lock()


def get_background_scheduler() -> BackgroundBackupScheduler:
    global _SCHEDULER_SINGLETON
    with _SINGLETON_LOCK:
        if _SCHEDULER_SINGLETON is None:
            _SCHEDULER_SINGLETON = BackgroundBackupScheduler()
        _SCHEDULER_SINGLETON.ensure_started()
        return _SCHEDULER_SINGLETON
