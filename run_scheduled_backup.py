"""Script CLI para ejecutar backups programados + deteccion de Drift + alertas Telegram (Cron / Task Scheduler)."""

from __future__ import annotations

import sys

from scheduler_service import run_backup_and_drift_cycle


def main() -> int:
    print("Iniciando ciclo programado de backup + deteccion de Configuration Drift...")
    report = run_backup_and_drift_cycle(actor="scheduled_cli", notify_telegram=True)
    print(f"[{report['ran_at']}] {report['summary']}")
    if report["telegram_sent"]:
        print(f"Alertas enviadas por Telegram: {', '.join(report['telegram_sent'])}")
    return 0 if report["error_count"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
