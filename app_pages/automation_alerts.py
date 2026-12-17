"""Backups programados automaticos, deteccion de Configuration Drift y alertas por Telegram."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from auth_rbac import require_permission
from notifier import (
    load_automation_config,
    save_automation_config,
    send_telegram_alert,
)
from scheduler_service import get_background_scheduler, run_backup_and_drift_cycle
from ui_helpers import (
    cached_query_audit_events,
    get_device_creds,
    get_session_actor,
    invalidate_operational_caches,
    render_mode_strip,
)

render_mode_strip()
require_permission("automation:manage", "configurar backups programados, detección de drift y alertas Telegram")
st.caption(
    "Programa backups automáticos con detección de cambios no autorizados (**Configuration Drift**) "
    "y recibe alertas instantáneas en tu chat o grupo de **Telegram**."
)

actor = get_session_actor()
scheduler = get_background_scheduler()
cfg = load_automation_config()
sched_cfg = cfg["scheduler"]
tg_cfg = cfg["telegram"]

# KPIs de estado del servicio
drift_events = cached_query_audit_events(limit=50, action="config_drift")
with st.grid(4):
    st.metric(
        "Programador automático",
        "Activo" if sched_cfg["enabled"] else "Pausado",
        delta="Hilo activo" if scheduler.is_running() else "Detenido",
        delta_color="off",
        border=True,
        height="stretch",
    )
    st.metric(
        "Alertas Telegram",
        "Habilitadas" if tg_cfg["enabled"] else "Deshabilitadas",
        delta="Configurado" if (tg_cfg["bot_token"] and tg_cfg["chat_id"]) else "Sin token/chat",
        delta_color="off",
        border=True,
        height="stretch",
    )
    st.metric(
        "Eventos de Drift",
        len(drift_events),
        border=True,
        height="stretch",
    )
    st.metric(
        "Última ejecución",
        sched_cfg["last_run_at"][:16] if sched_cfg["last_run_at"] else "Pendiente",
        delta=sched_cfg["last_status"] or "Sin historial",
        delta_color="off",
        border=True,
        height="stretch",
    )

col_sched, col_tg = st.columns(2)

# 1. Configuracion de backups programados y Drift
with col_sched:
    with st.container(border=True, height="stretch"):
        st.subheader("Backups programados y Drift", icon=":material/schedule:")
        with st.form("scheduler_config_form"):
            sc_enabled = st.toggle(
                "Activar backups automáticos en segundo plano",
                value=bool(sched_cfg["enabled"]),
            )
            sc_mode = st.segmented_control(
                "Tipo de programación",
                options=["interval", "daily"],
                default=sched_cfg["mode"] if sched_cfg["mode"] in ("interval", "daily") else "interval",
                format_func=lambda m: "Cada N horas" if m == "interval" else "Diario a hora fija",
                width="stretch",
            ) or "interval"
            c_int, c_hr = st.columns(2)
            sc_interval = c_int.number_input(
                "Intervalo (horas)",
                min_value=1,
                max_value=168,
                value=int(sched_cfg.get("interval_hours", 24)),
                step=1,
            )
            sc_daily = c_hr.text_input(
                "Hora diaria (HH:MM 24h)",
                value=str(sched_cfg.get("daily_time", "02:00")),
                max_chars=5,
                help="Ejemplo: 02:00 para respaldo nocturno a las 2:00 AM.",
            )
            sc_workers = st.number_input(
                "Hilos paralelos en respaldo programado",
                min_value=1,
                max_value=10,
                value=int(sched_cfg.get("max_workers", 5)),
                step=1,
            )
            save_sc = st.form_submit_button(
                "Guardar programación",
                type="primary",
                icon=":material/save:",
                width="stretch",
            )
            if save_sc:
                cfg["scheduler"].update(
                    {
                        "enabled": sc_enabled,
                        "mode": sc_mode,
                        "interval_hours": int(sc_interval),
                        "daily_time": sc_daily.strip() or "02:00",
                        "max_workers": int(sc_workers),
                    }
                )
                save_automation_config(cfg)
                st.toast("Programación de backups guardada.", icon=":material/check_circle:")
                st.rerun()

        if sched_cfg.get("last_summary"):
            st.caption(f"Último resultado: {sched_cfg['last_summary']}")

        if st.button(
            "Ejecutar ciclo de backup + Drift ahora",
            icon=":material/sync:",
            width="stretch",
            key="sched_run_now_btn",
        ):
            with st.status("Ejecutando ciclo de backup y detección de Drift...", expanded=True) as box:
                rep = run_backup_and_drift_cycle(
                    creds_provider=get_device_creds,
                    actor=actor,
                    notify_telegram=True,
                )
                invalidate_operational_caches()
                st.write(rep["summary"])
                if rep["telegram_sent"]:
                    st.write(f":material/send: Alertas Telegram enviadas: {', '.join(rep['telegram_sent'])}")
                box.update(
                    label="Ciclo completado" if rep["error_count"] == 0 else "Ciclo finalizado con errores",
                    state="complete" if rep["error_count"] == 0 else "error",
                )

        st.caption(
            "Tip Windows/Linux: también puedes ejecutar `python run_scheduled_backup.py` desde el Programador de tareas o cron."
        )

# 2. Configuracion de Telegram Bot
with col_tg:
    with st.container(border=True, height="stretch"):
        st.subheader("Notificaciones por Telegram", icon=":material/notifications_active:")
        st.caption(
            "Crea un bot con `@BotFather` para obtener el Token y obtén el `Chat ID` de tu chat o grupo NOC. "
            "Se guarda únicamente en `logs/automation_config.json` (ignorado por Git)."
        )
        with st.form("telegram_config_form"):
            tg_enabled = st.toggle(
                "Habilitar notificaciones por Telegram",
                value=bool(tg_cfg["enabled"]),
            )
            tg_token = st.text_input(
                "Bot Token de Telegram",
                value=str(tg_cfg.get("bot_token", "")),
                type="password",
                placeholder="123456789:ABCdefGHIjklMNOpqrSTUvwxYZ",
            )
            tg_chat = st.text_input(
                "Chat ID o ID de grupo",
                value=str(tg_cfg.get("chat_id", "")),
                placeholder="Ej. -1001234567890 o 987654321",
            )
            tg_on_drift = st.checkbox(
                "Alertar al detectar Configuration Drift (cambios no autorizados)",
                value=bool(tg_cfg.get("alert_on_drift", True)),
            )
            tg_on_err = st.checkbox(
                "Alertar cuando falle un backup programado",
                value=bool(tg_cfg.get("alert_on_backup_error", True)),
            )
            tg_on_deploy = st.checkbox(
                "Notificar despliegues de VLANs en producción",
                value=bool(tg_cfg.get("alert_on_deploy", True)),
            )
            save_tg = st.form_submit_button(
                "Guardar configuración Telegram",
                type="primary",
                icon=":material/save:",
                width="stretch",
            )
            if save_tg:
                cfg["telegram"].update(
                    {
                        "enabled": tg_enabled,
                        "bot_token": tg_token.strip(),
                        "chat_id": tg_chat.strip(),
                        "alert_on_drift": tg_on_drift,
                        "alert_on_backup_error": tg_on_err,
                        "alert_on_deploy": tg_on_deploy,
                    }
                )
                save_automation_config(cfg)
                st.toast("Configuración de Telegram guardada.", icon=":material/check_circle:")
                st.rerun()

        if st.button(
            "Enviar mensaje de prueba a Telegram",
            icon=":material/send:",
            width="stretch",
            key="tg_send_test_btn",
        ):
            res = send_telegram_alert(
                f"Prueba de conectividad exitosa desde NetAuto DevNet Studio.\nOperador: {actor}",
                title="Prueba de notificaciones NOC",
                level="success",
                actor=actor,
            )
            invalidate_operational_caches()
            if res["ok"]:
                st.success(res["message"], icon=":material/check_circle:")
            else:
                st.error(res["message"], title="Error al enviar a Telegram", icon=":material/error:")

# 3. Historial de eventos de Configuration Drift
st.subheader("Historial de Configuration Drift detectado", icon=":material/alarm:")
if drift_events:
    drift_df = pd.DataFrame(
        [
            {
                "Fecha": e["timestamp"],
                "Equipo": e["device"],
                "Protocolo": e["protocol"],
                "Resumen": e["diff_summary"],
                "Detalle": e["message"],
            }
            for e in drift_events
        ]
    )
    st.dataframe(
        drift_df,
        hide_index=True,
        key="drift_history_table",
        alt="Historial de eventos de Configuration Drift detectados por el programador de backups.",
        column_config={
            "Fecha": st.column_config.TextColumn("Fecha", pinned=True),
        },
    )
    for idx, e in enumerate(drift_events[:10]):
        diff_body = e.get("details", {}).get("diff", "")
        if diff_body:
            exp = st.expander(
                f"Diff de {e['device']} ({e['timestamp'][:19]}) — {e['diff_summary']}",
                icon=":material/difference:",
                on_change="rerun",
            )
            if exp.open:
                with exp:
                    st.code(diff_body, language="diff")
else:
    st.info(
        "No se han registrado eventos de Configuration Drift todavía. Aparecerán aquí si un backup "
        "programado detecta modificaciones respecto al snapshot anterior.",
        icon=":material/info:",
    )
