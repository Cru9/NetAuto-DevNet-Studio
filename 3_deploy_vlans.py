"""Fase 2: Despliegue seguro de VLANs en Cisco SF300 y Huawei S5735 usando Jinja2."""

from __future__ import annotations

import argparse
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml
from netmiko import ConnectHandler

from drivers import parse_vlans_output
from net_utils import (
    BACKUPS_DIR,
    BASE_DIR,
    VENDOR_COMMANDS,
    build_netmiko_params,
    load_inventory,
    render_template,
    resolve_credentials,
    safe_save_config,
)

DEFAULT_VARS_FILE = BASE_DIR / "config_vars" / "vlans.yaml"


def load_vlan_vars(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    vlans = data.get("vlans", [])
    if not vlans:
        raise ValueError(f"No se encontraron VLANs en {path}")
    for v in vlans:
        vid = int(v["id"])
        if not (2 <= vid <= 4094):
            raise ValueError(f"VLAN ID invalido: {vid} (usa 2..4094)")
        if " " in str(v["name"]):
            raise ValueError(
                f"El nombre de VLAN '{v['name']}' tiene espacios; usa guiones o guion bajo."
            )
    return {"vlans": vlans}


def deploy_to_device(
    device: dict[str, Any],
    creds: dict[str, str],
    commands: list[str],
    expected_vlan_ids: list[str],
    save: bool,
    timestamp: str,
) -> tuple[bool, str]:
    """Toma backup previo, aplica comandos, valida VLANs y guarda configuracion."""
    name = device["name"]
    dtype = device["device_type"]
    cmds_ro = VENDOR_COMMANDS[dtype]

    params = build_netmiko_params(device, creds)
    with ConnectHandler(**params) as conn:
        # 1. Backup previo al cambio (obligatorio antes de tocar configuracion)
        pre_cfg = conn.send_command(cmds_ro["running_config"], read_timeout=60)
        dev_dir = BACKUPS_DIR / name
        dev_dir.mkdir(parents=True, exist_ok=True)
        pre_file = dev_dir / f"pre_change_{timestamp}.cfg"
        pre_file.write_text(pre_cfg, encoding="utf-8")

        # 2. Aplicar comandos de configuracion
        cfg_output = conn.send_config_set(commands, read_timeout=60)

        # 3. Verificacion post-cambio estricta (TextFSM / regex)
        vlan_table = conn.send_command(cmds_ro["vlans"], read_timeout=30)
        parsed_ids = {str(v["id"]) for v in parse_vlans_output(dtype, vlan_table)}
        missing = [vid for vid in expected_vlan_ids if vid not in parsed_ids]
        if missing:
            return (
                False,
                f"VLAN(s) {missing} no detectadas tras aplicar. Revisa output:\n{cfg_output}",
            )

        # 4. Guardar en memoria no volatil (opcional con --no-save para pruebas en RAM)
        if save:
            safe_save_config(conn, dtype)
            saved_note = "config guardada en startup/flash"
        else:
            saved_note = "NO guardada en startup (--no-save activo)"

        return True, f"Aplicado, validado y {saved_note}. Backup previo: {pre_file.name}"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Despliega VLANs en Cisco SF300 y Huawei S5735 desde un solo YAML."
    )
    parser.add_argument(
        "--vars",
        type=Path,
        default=DEFAULT_VARS_FILE,
        help="Archivo YAML con la lista de VLANs (default: config_vars/vlans.yaml)",
    )
    parser.add_argument("--device", help="Aplicar solo a un switch (recomendado para prueba canary)")
    parser.add_argument("--group", help="Filtrar por grupo del inventario")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Aplica los cambios realmente. Sin este flag solo hace dry-run.",
    )
    parser.add_argument(
        "--no-save",
        action="store_true",
        help="Aplica en running-config sin guardar a memoria (util para pruebas con reinicio)",
    )
    args = parser.parse_args()

    vlan_context = load_vlan_vars(args.vars)
    expected_ids = [str(v["id"]) for v in vlan_context["vlans"]]
    devices = load_inventory(device_filter=args.device, group_filter=args.group)
    if not devices:
        print("No hay equipos que coincidan con el filtro.")
        return

    # Siempre mostramos primero el plan exacto de comandos por equipo
    plan: list[tuple[dict[str, Any], list[str]]] = []
    for dev in devices:
        cmds = render_template(dev["device_type"], "vlans.j2", vlan_context)
        plan.append((dev, cmds))

    print("=== PLAN DE CAMBIOS GENERADO ===")
    for dev, cmds in plan:
        print(f"\n[{dev['name']}] ({dev['device_type']} @ {dev['host']}):")
        for line in cmds:
            print(f"  {line}")

    if not args.apply:
        print("\nModo DRY-RUN: no se realizo ningun cambio.")
        print("Para aplicar en un solo equipo primero (canary), usa:")
        print(f"  .venv\\Scripts\\python 3_deploy_vlans.py --device {devices[0]['name']} --apply")
        return

    creds_map = resolve_credentials(devices)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    print("\n=== APLICANDO CAMBIOS (secuencial fail-fast) ===")

    # Ejecucion secuencial fail-fast: si falla un switch, se detiene antes de tocar los demas
    for dev, cmds in plan:
        name = dev["name"]
        try:
            ok, msg = deploy_to_device(
                device=dev,
                creds=creds_map[name],
                commands=cmds,
                expected_vlan_ids=expected_ids,
                save=not args.no_save,
                timestamp=timestamp,
            )
            if ok:
                print(f"[OK] {name}: {msg}")
            else:
                print(f"[FAIL] {name}: {msg}")
                print("Ejecucion detenida (fail-fast) para proteger el resto de la red.")
                break
        except Exception as exc:
            print(f"[ERROR] {name}: {exc}")
            print("Ejecucion detenida (fail-fast) para proteger el resto de la red.")
            break


if __name__ == "__main__":
    main()
