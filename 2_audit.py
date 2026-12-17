"""Fase 1 (Solo lectura): Auditoria rapida multivendor (version, VLANs, interfaces)."""

from __future__ import annotations

import argparse
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Any

from netmiko import ConnectHandler

from net_utils import (
    REPORTS_DIR,
    VENDOR_COMMANDS,
    build_netmiko_params,
    load_inventory,
    resolve_credentials,
)

AUDIT_KEYS = ("version", "vlans", "interfaces")


def audit_device(device: dict[str, Any], creds: dict[str, str]) -> dict[str, Any]:
    """Ejecuta comandos de diagnostico de solo lectura en un switch."""
    name = device["name"]
    dtype = device["device_type"]
    cmds = VENDOR_COMMANDS[dtype]
    outputs: dict[str, str] = {}

    try:
        params = build_netmiko_params(device, creds)
        with ConnectHandler(**params) as conn:
            for key in AUDIT_KEYS:
                outputs[key] = conn.send_command(cmds[key], read_timeout=45)

        return {
            "name": name,
            "host": device["host"],
            "device_type": dtype,
            "group": device.get("group", ""),
            "status": "OK",
            "error": "",
            "outputs": outputs,
        }
    except Exception as exc:
        return {
            "name": name,
            "host": device["host"],
            "device_type": dtype,
            "group": device.get("group", ""),
            "status": "FAIL",
            "error": str(exc),
            "outputs": {},
        }


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Auditoria de solo lectura para Cisco SF300 y Huawei S5735."
    )
    parser.add_argument("--device", help="Auditar solo un equipo")
    parser.add_argument("--group", help="Filtrar por grupo")
    parser.add_argument("--workers", type=int, default=5, help="Conexiones paralelas")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Muestra los comandos de solo lectura que se ejecutarian",
    )
    args = parser.parse_args()

    devices = load_inventory(device_filter=args.device, group_filter=args.group)
    if not devices:
        print("No hay equipos que coincidan con el filtro.")
        return

    if args.dry_run:
        print("=== MODO DRY-RUN (Auditoria solo lectura) ===")
        for dev in devices:
            cmds = [VENDOR_COMMANDS[dev["device_type"]][k] for k in AUDIT_KEYS]
            print(f"- {dev['name']} ({dev['device_type']} @ {dev['host']}): {cmds}")
        return

    creds_map = resolve_credentials(devices)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [
            pool.submit(audit_device, dev, creds_map[dev["name"]]) for dev in devices
        ]
        for future in as_completed(futures):
            res = future.result()
            results.append(res)
            print(f"[{res['status']}] {res['name']} ({res['host']}) {res['error']}")

    results.sort(key=lambda r: r["name"])

    csv_path = REPORTS_DIR / f"audit_summary_{timestamp}.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(
            fh, fieldnames=["name", "host", "device_type", "group", "status", "error"]
        )
        writer.writeheader()
        for r in results:
            writer.writerow({k: r[k] for k in writer.fieldnames})

    txt_path = REPORTS_DIR / f"audit_detail_{timestamp}.txt"
    with txt_path.open("w", encoding="utf-8") as fh:
        for r in results:
            fh.write(f"{'=' * 70}\n")
            fh.write(f"EQUIPO: {r['name']} | {r['device_type']} | {r['host']} | {r['status']}\n")
            fh.write(f"{'=' * 70}\n")
            if r["error"]:
                fh.write(f"ERROR: {r['error']}\n\n")
                continue
            for key in AUDIT_KEYS:
                cmd = VENDOR_COMMANDS[r["device_type"]][key]
                fh.write(f"\n--- {key.upper()} ({cmd}) ---\n")
                fh.write(r["outputs"].get(key, "") + "\n")

    print(f"\nReportes generados:\n- Resumen CSV: {csv_path}\n- Detalle TXT: {txt_path}")


if __name__ == "__main__":
    main()
