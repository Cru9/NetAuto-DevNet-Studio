"""Fase 1 (Solo lectura): Backup automatico + diff para Cisco SF300 y Huawei S5735."""

from __future__ import annotations

import argparse
import difflib
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Any

from netmiko import ConnectHandler

from net_utils import (
    BACKUPS_DIR,
    VENDOR_COMMANDS,
    build_netmiko_params,
    load_inventory,
    resolve_credentials,
)


def backup_device(
    device: dict[str, Any],
    creds: dict[str, str],
    timestamp: str,
) -> tuple[str, bool, str]:
    """Descarga la configuracion activa, guarda historico y muestra si hubo cambios."""
    name = device["name"]
    dtype = device["device_type"]
    cmd = VENDOR_COMMANDS[dtype]["running_config"]

    try:
        params = build_netmiko_params(device, creds)
        with ConnectHandler(**params) as conn:
            config = conn.send_command(cmd, read_timeout=60)

        dev_dir = BACKUPS_DIR / name
        latest_dir = BACKUPS_DIR / "latest"
        dev_dir.mkdir(parents=True, exist_ok=True)
        latest_dir.mkdir(parents=True, exist_ok=True)

        latest_file = latest_dir / f"{name}.cfg"
        previous_config = (
            latest_file.read_text(encoding="utf-8") if latest_file.exists() else None
        )

        archive_file = dev_dir / f"{timestamp}.cfg"
        archive_file.write_text(config, encoding="utf-8")
        latest_file.write_text(config, encoding="utf-8")

        if previous_config is None:
            status_msg = f"Primer backup guardado en {archive_file.name}"
        elif previous_config == config:
            status_msg = f"Sin cambios respecto al ultimo backup ({archive_file.name})"
        else:
            diff_lines = list(
                difflib.unified_diff(
                    previous_config.splitlines(),
                    config.splitlines(),
                    fromfile="anterior",
                    tofile="actual",
                    lineterm="",
                )
            )
            diff_file = dev_dir / f"{timestamp}.diff"
            diff_file.write_text("\n".join(diff_lines), encoding="utf-8")
            changed = sum(1 for l in diff_lines if l.startswith(("+", "-")) and not l.startswith(("+++", "---")))
            status_msg = f"CAMBIOS DETECTADOS ({changed} lineas) -> {diff_file.name}"

        return name, True, status_msg
    except Exception as exc:
        return name, False, f"ERROR: {exc}"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Backup automatico multivendor (Cisco SF300 + Huawei S5735)."
    )
    parser.add_argument("--device", help="Ejecutar solo en un switch especifico (ej. canary)")
    parser.add_argument("--group", help="Filtrar por grupo del inventario")
    parser.add_argument("--workers", type=int, default=5, help="Conexiones paralelas (default: 5)")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Muestra equipos y comandos sin abrir conexiones SSH",
    )
    args = parser.parse_args()

    devices = load_inventory(device_filter=args.device, group_filter=args.group)
    if not devices:
        print("No hay equipos que coincidan con el filtro.")
        return

    if args.dry_run:
        print("=== MODO DRY-RUN (sin conexion SSH) ===")
        for dev in devices:
            cmd = VENDOR_COMMANDS[dev["device_type"]]["running_config"]
            print(f"- {dev['name']} ({dev['device_type']} @ {dev['host']}): '{cmd}'")
        return

    creds_map = resolve_credentials(devices)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    print(f"Iniciando backup de {len(devices)} equipo(s) [{timestamp}]...\n")

    ok_count = 0
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {
            pool.submit(backup_device, dev, creds_map[dev["name"]], timestamp): dev
            for dev in devices
        }
        for future in as_completed(futures):
            name, ok, msg = future.result()
            tag = "OK" if ok else "FAIL"
            if ok:
                ok_count += 1
            print(f"[{tag}] {name}: {msg}")

    print(f"\nResumen: {ok_count}/{len(devices)} backups completados en {Path(BACKUPS_DIR)}")


if __name__ == "__main__":
    main()
