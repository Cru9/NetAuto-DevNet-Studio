"""Pruebas automatizadas del Paquete NOC Operativo (Telnet, Monitor TCP, Buscador MAC e Importacion CSV/XLSX)."""

from __future__ import annotations

import io
import socket
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

from pydantic import ValidationError

from drivers import (
    get_protocol_name,
    parse_mac_table_output,
    probe_device_reachability,
    probe_inventory_concurrent,
    search_mac_concurrent,
)
from models import DeviceModel, format_mac_colon, normalize_mac_query
from net_utils import (
    build_inventory_csv_template,
    build_netmiko_params,
    parse_inventory_upload,
    validate_bulk_inventory_rows,
)


def _make_minimal_xlsx(rows: list[list[str]]) -> bytes:
    """Construye un archivo .xlsx minimo valido (OpenXML) en memoria para pruebas."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="xml" ContentType="application/xml"/>'
            "</Types>",
        )
        row_xml_parts: list[str] = []
        for r_idx, row in enumerate(rows, start=1):
            cells = []
            for c_idx, val in enumerate(row):
                col_letter = chr(ord("A") + c_idx)
                cells.append(
                    f'<c r="{col_letter}{r_idx}" t="inlineStr"><is><t>{val}</t></is></c>'
                )
            row_xml_parts.append(f'<row r="{r_idx}">{"".join(cells)}</row>')
        sheet_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f'<sheetData>{"".join(row_xml_parts)}</sheetData></worksheet>'
        )
        zf.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return buf.getvalue()


class TestTelnetAndReachability(unittest.TestCase):
    def test_telnet_model_and_netmiko_params(self) -> None:
        dev_sf = DeviceModel(
            name="sw-legado-01",
            host="192.168.10.50",
            device_type="cisco_s300",
            transport="telnet",
            port=23,
        )
        params_sf = build_netmiko_params(dev_sf.model_dump(), {"username": "u", "password": "p", "secret": ""})
        self.assertEqual(params_sf["device_type"], "cisco_s300_telnet")
        self.assertEqual(params_sf["port"], 23)
        self.assertIn("Telnet", get_protocol_name("cisco_s300", "telnet"))

        dev_hw = DeviceModel(
            name="sw-hw-legado",
            host="192.168.10.51",
            device_type="huawei",
            transport="telnet",
            port=23,
        )
        params_hw = build_netmiko_params(dev_hw.model_dump(), {"username": "u", "password": "p", "secret": ""})
        self.assertEqual(params_hw["device_type"], "huawei_telnet")

        # RESTCONF no permite Telnet
        with self.assertRaises(ValidationError):
            DeviceModel(
                name="rtr-rest",
                host="10.0.0.1",
                device_type="iosxe_restconf",
                transport="telnet",
            )

    def test_live_tcp_reachability_online_and_offline(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        open_port = srv.getsockname()[1]

        # Obtener un puerto cerrado
        tmp_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tmp_s.bind(("127.0.0.1", 0))
        closed_port = tmp_s.getsockname()[1]
        tmp_s.close()

        try:
            devs = [
                {
                    "name": "sw-up",
                    "host": "127.0.0.1",
                    "device_type": "cisco_s300",
                    "transport": "ssh",
                    "port": open_port,
                },
                {
                    "name": "sw-down",
                    "host": "127.0.0.1",
                    "device_type": "huawei",
                    "transport": "telnet",
                    "port": closed_port,
                },
            ]
            single = probe_device_reachability(devs[0], timeout=1.0)
            self.assertTrue(single["online"])
            self.assertIsNotNone(single["latency_ms"])

            batch = probe_inventory_concurrent(devs, timeout=0.5, max_workers=2)
            self.assertEqual([r["device"] for r in batch], ["sw-up", "sw-down"])
            self.assertEqual(batch[0]["status"], "ONLINE")
            self.assertEqual(batch[1]["status"], "OFFLINE")
        finally:
            srv.close()


class TestMacFinderAndBulkImport(unittest.TestCase):
    def test_mac_normalization_and_multivendor_parsing(self) -> None:
        self.assertEqual(normalize_mac_query("AA:BB:CC:DD:EE:FF"), "aabbccddeeff")
        self.assertEqual(normalize_mac_query("aabb-ccdd-eeff"), "aabbccddeeff")
        self.assertEqual(normalize_mac_query("aabb.ccdd.eeff"), "aabbccddeeff")
        self.assertEqual(normalize_mac_query("ee:ff"), "eeff")
        self.assertEqual(format_mac_colon("aabb-ccdd-eeff"), "AA:BB:CC:DD:EE:FF")

        with self.assertRaises(ValueError):
            normalize_mac_query("zz:11")

        sf_out = (
            "Vlan       Mac Address         Port       Type\n"
            "---- --------------------- ---------- ------------\n"
            " 100   aa:bb:cc:dd:ee:ff    gi1/0/12    dynamic\n"
            " 100   11:22:33:44:55:66    gi1/0/24    dynamic\n"
        )
        parsed_sf = parse_mac_table_output("cisco_s300", sf_out)
        self.assertEqual(len(parsed_sf), 2)
        self.assertEqual(parsed_sf[0]["port"], "gi1/0/12")
        self.assertEqual(parsed_sf[0]["mac"], "AA:BB:CC:DD:EE:FF")

        hw_out = (
            "MAC Address    VLAN/VSI/BD   Learned-From        Type\n"
            "-------------------------------------------------------\n"
            "aabb-ccdd-eeff 100/-/-       GE0/0/15            dynamic\n"
            "0011-2233-4455 200/-/-       GE0/0/24            dynamic\n"
        )
        parsed_hw = parse_mac_table_output("huawei", hw_out)
        self.assertEqual(len(parsed_hw), 2)
        self.assertEqual(parsed_hw[0]["mac"], "AA:BB:CC:DD:EE:FF")
        self.assertEqual(parsed_hw[0]["vlan"], "100")
        self.assertEqual(parsed_hw[0]["port"], "GE0/0/15")

    def test_search_mac_concurrent_with_access_and_uplink_detection(self) -> None:
        devs = [
            {"name": "sw-sf", "host": "10.0.0.1", "device_type": "cisco_s300", "transport": "ssh"},
            {"name": "sw-hw", "host": "10.0.0.2", "device_type": "huawei", "transport": "telnet"},
        ]

        def _fake_connect(**kwargs):
            m = MagicMock()
            m.__enter__.return_value = m
            if kwargs["device_type"] == "cisco_s300":
                m.send_command.return_value = "100  aa:bb:cc:dd:ee:ff  gi1/0/5  dynamic\n"
            else:
                # 4 MACs en GE0/0/24 -> debe etiquetarse como Posible Uplink/Trunk
                m.send_command.return_value = (
                    "aabb-ccdd-eeff 100/-/- GE0/0/24 dynamic\n"
                    "0011-2233-4401 100/-/- GE0/0/24 dynamic\n"
                    "0011-2233-4402 100/-/- GE0/0/24 dynamic\n"
                    "0011-2233-4403 100/-/- GE0/0/24 dynamic\n"
                )
            return m

        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            with (
                patch("drivers.ConnectHandler", side_effect=_fake_connect),
                patch("audit_logger.AUDIT_DB_FILE", tmp_root / "audit.db"),
                patch("audit_logger.AUDIT_LOG_FILE", tmp_root / "audit.jsonl"),
            ):
                res = search_mac_concurrent(
                    devs,
                    creds_provider=lambda _: {"username": "u", "password": "p", "secret": ""},
                    mac_query="AA:BB:CC:DD:EE:FF",
                    max_workers=2,
                    actor="noc_admin",
                )
        self.assertEqual(res["total_matches"], 2)
        self.assertEqual(res["error_count"], 0)
        by_sw = {m["Switch"]: m for m in res["matches"]}
        self.assertIn("acceso", by_sw["sw-sf"]["Rol de puerto"].lower())
        self.assertIn("uplink", by_sw["sw-hw"]["Rol de puerto"].lower())

    def test_bulk_csv_and_xlsx_import_validation(self) -> None:
        csv_bytes = build_inventory_csv_template().encode("utf-8")
        csv_rows = parse_inventory_upload("equipos.csv", csv_bytes)
        self.assertEqual(len(csv_rows), 3)

        existing = [
            {
                "name": "sw-piso1-sf300-01",
                "host": "192.168.10.11",
                "device_type": "cisco_s300",
                "transport": "ssh",
                "port": 22,
            }
        ]
        rep_skip = validate_bulk_inventory_rows(csv_rows, existing, duplicate_policy="skip")
        self.assertEqual(rep_skip["new_count"], 2)
        self.assertEqual(rep_skip["skip_count"], 1)
        self.assertEqual(rep_skip["error_count"], 0)

        rep_upd = validate_bulk_inventory_rows(csv_rows, existing, duplicate_policy="update")
        self.assertEqual(rep_upd["new_count"], 2)
        self.assertEqual(rep_upd["update_count"], 1)

        # Prueba lectura nativa de archivo Excel .xlsx con una fila valida y una invalida
        xlsx_bytes = _make_minimal_xlsx(
            [
                ["name", "host", "device_type", "transport", "port", "group", "site"],
                ["sw-excel-01", "10.20.30.1", "huawei", "telnet", "23", "acceso", "norte"],
                ["bad name", "no-ip", "cisco_s300", "ssh", "22", "acceso", "norte"],
            ]
        )
        xlsx_rows = parse_inventory_upload("lote.xlsx", xlsx_bytes)
        self.assertEqual(len(xlsx_rows), 2)
        rep_xlsx = validate_bulk_inventory_rows(xlsx_rows, [])
        self.assertEqual(rep_xlsx["new_count"], 1)
        self.assertEqual(rep_xlsx["error_count"], 1)
        self.assertEqual(rep_xlsx["valid_to_apply"][0]["transport"], "telnet")


if __name__ == "__main__":
    unittest.main()
