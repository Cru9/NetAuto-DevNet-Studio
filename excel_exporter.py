"""Exportador ejecutivo a Excel (.xlsx) multi-hoja compatible con openpyxl y stdlib OpenXML."""

from __future__ import annotations

import io
import zipfile
from datetime import datetime
from typing import Any
from xml.sax.saxutils import escape

from drivers import get_protocol_name
from models import DEVICE_TYPE_LABELS


def _col_letter(col_idx: int) -> str:
    """Convierte indice 1-based a letra de columna Excel (1->A, 27->AA)."""
    letters = ""
    n = col_idx
    while n > 0:
        n, rem = divmod(n - 1, 26)
        letters = chr(65 + rem) + letters
    return letters


def _write_xlsx_stdlib(sheets: list[tuple[str, list[list[Any]]]]) -> bytes:
    """Genera un archivo .xlsx OpenXML multi-hoja valido usando solo zipfile + XML."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        sheet_overrides = "".join(
            f'<Override PartName="/xl/worksheets/sheet{i}.xml" '
            f'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
            for i in range(1, len(sheets) + 1)
        )
        zf.writestr(
            "[Content_Types].xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
            f"{sheet_overrides}</Types>",
        )
        zf.writestr(
            "_rels/.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
            "</Relationships>",
        )

        # Estilos: 0=normal, 1=encabezado azul corporativo con texto blanco en negrita
        zf.writestr(
            "xl/styles.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            '<fonts count="2">'
            '<font><sz val="11"/><name val="Calibri"/></font>'
            '<font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>'
            "</fonts>"
            '<fills count="3">'
            '<fill><patternFill patternType="none"/></fill>'
            '<fill><patternFill patternType="gray125"/></fill>'
            '<fill><patternFill patternType="solid"><fgColor rgb="FF1D4ED8"/><bgColor indexed="64"/></patternFill></fill>'
            "</fills>"
            '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
            '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
            '<cellXfs count="2">'
            '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
            '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/>'
            "</cellXfs>"
            "</styleSheet>",
        )

        wb_sheets = "".join(
            f'<sheet name="{escape(name[:31])}" sheetId="{i}" r:id="rId{i}"/>'
            for i, (name, _) in enumerate(sheets, start=1)
        )
        zf.writestr(
            "xl/workbook.xml",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            f"<sheets>{wb_sheets}</sheets></workbook>",
        )

        wb_rels = "".join(
            f'<Relationship Id="rId{i}" '
            f'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            f'Target="worksheets/sheet{i}.xml"/>'
            for i in range(1, len(sheets) + 1)
        )
        style_rid = len(sheets) + 1
        zf.writestr(
            "xl/_rels/workbook.xml.rels",
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            f"{wb_rels}"
            f'<Relationship Id="rId{style_rid}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
            "</Relationships>",
        )

        for s_idx, (_, rows) in enumerate(sheets, start=1):
            col_widths: dict[int, int] = {}
            row_xml: list[str] = []
            for r_idx, row in enumerate(rows, start=1):
                cells: list[str] = []
                style_attr = ' s="1"' if r_idx == 1 else ""
                for c_idx, val in enumerate(row, start=1):
                    col_ref = f"{_col_letter(c_idx)}{r_idx}"
                    text_val = "" if val is None else str(val)
                    col_widths[c_idx] = min(55, max(col_widths.get(c_idx, 12), len(text_val) + 3))
                    if isinstance(val, (int, float)) and not isinstance(val, bool) and r_idx > 1:
                        cells.append(f'<c r="{col_ref}"{style_attr}><v>{val}</v></c>')
                    else:
                        cells.append(
                            f'<c r="{col_ref}" t="inlineStr"{style_attr}><is><t>{escape(text_val)}</t></is></c>'
                        )
                row_xml.append(f'<row r="{r_idx}">{"".join(cells)}</row>')

            cols_xml = ""
            if col_widths:
                col_defs = "".join(
                    f'<col min="{ci}" max="{ci}" width="{w}" customWidth="1"/>'
                    for ci, w in sorted(col_widths.items())
                )
                cols_xml = f"<cols>{col_defs}</cols>"

            sheet_xml = (
                '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                f"{cols_xml}<sheetData>{''.join(row_xml)}</sheetData></worksheet>"
            )
            zf.writestr(f"xl/worksheets/sheet{s_idx}.xml", sheet_xml)

    return buf.getvalue()


def _write_xlsx_openpyxl(sheets: list[tuple[str, list[list[Any]]]]) -> bytes:
    import openpyxl  # type: ignore[import-not-found]
    from openpyxl.styles import Font, PatternFill  # type: ignore[import-not-found]

    wb = openpyxl.Workbook()
    header_fill = PatternFill(start_color="1D4ED8", end_color="1D4ED8", fill_type="solid")
    header_font = Font(bold=True, color="FFFFFF")

    for idx, (title, rows) in enumerate(sheets):
        ws = wb.active if idx == 0 else wb.create_sheet(title=title[:31])
        ws.title = title[:31]
        for r_idx, row in enumerate(rows, start=1):
            ws.append(row)
            if r_idx == 1:
                for c_idx in range(1, len(row) + 1):
                    cell = ws.cell(row=1, column=c_idx)
                    cell.fill = header_fill
                    cell.font = header_font
        ws.freeze_panes = "A2"
        for col in ws.columns:
            max_len = max((len(str(c.value or "")) for c in col), default=10)
            ws.column_dimensions[col[0].column_letter].width = min(55, max(12, max_len + 3))

    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def build_executive_excel(
    *,
    devices: list[dict[str, Any]],
    backup_index: dict[str, list[dict[str, Any]]],
    audit_stats: dict[str, Any],
    audit_events: list[dict[str, Any]],
    compliance_report: dict[str, Any],
    reachability: list[dict[str, Any]] | None = None,
    generated_by: str = "admin",
) -> bytes:
    """Construye un reporte ejecutivo multi-hoja (.xlsx) listo para direccion y auditorias."""
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    reach_map = {r["device"]: r for r in (reachability or [])}
    comp_map = {c["device"]: c for c in compliance_report.get("devices", [])}
    devices_with_bk = sum(1 for d in devices if d["name"] in backup_index)
    telnet_count = sum(1 for d in devices if str(d.get("transport", "ssh")).lower() == "telnet")

    # Hoja 1: Resumen Ejecutivo
    sheet_summary: list[list[Any]] = [
        ["Indicador", "Valor", "Observación"],
        ["Fecha de generación", now_str, f"Generado por: {generated_by}"],
        ["Total de equipos en inventario", len(devices), f"{len({d.get('site', '') for d in devices})} sitio(s)"],
        ["Equipos con conexión Telnet (legado)", telnet_count, "Recomendado migrar a SSH"],
        ["Cobertura de backups", f"{devices_with_bk}/{len(devices)}", "Equipos con al menos 1 snapshot .cfg"],
        ["Cumplimiento promedio (Hardening)", f"{compliance_report.get('avg_score', 0.0)}%", f"{compliance_report.get('compliant_count', 0)} cumplen (>=85%)"],
        ["Equipos en estado Crítico (<60%)", compliance_report.get("critical_count", 0), "Requieren plan de remediación"],
        ["Tasa de éxito operativa", f"{audit_stats.get('success_rate', 100.0)}%", f"{audit_stats.get('ok_count', 0)} OK / {audit_stats.get('error_count', 0)} errores"],
        ["Eventos registrados en auditoría", audit_stats.get("total", 0), "Almacenados en SQLite (logs/audit.db)"],
    ]

    # Hoja 2: Inventario y Salud
    sheet_inventory: list[list[Any]] = [
        [
            "Equipo",
            "Host / IP",
            "Plataforma",
            "Transporte",
            "Puerto",
            "Grupo",
            "Sitio",
            "Conectividad",
            "Latencia (ms)",
            "Último Backup",
            "Snapshots",
            "Hardening (%)",
        ]
    ]
    for d in devices:
        name = d["name"]
        tr = str(d.get("transport", "ssh")).lower()
        pr = reach_map.get(name)
        bk_list = backup_index.get(name, [])
        comp = comp_map.get(name)
        sheet_inventory.append(
            [
                name,
                d["host"],
                DEVICE_TYPE_LABELS.get(d["device_type"], d["device_type"]),
                tr.upper(),
                int(d.get("port", 22)),
                d.get("group", ""),
                d.get("site", ""),
                pr["status"] if pr else "Sin sondeo",
                pr["latency_ms"] if (pr and pr["latency_ms"] is not None) else "",
                bk_list[0]["modified"] if bk_list else "Pendiente",
                len(bk_list),
                comp["score_pct"] if (comp and comp["has_config"]) else "Sin backup",
            ]
        )

    # Hoja 3: Cumplimiento Hardening detallado
    sheet_compliance: list[list[Any]] = [
        ["Equipo", "Host", "Protocolo", "Cumplimiento (%)", "Calificación", "Control", "Severidad", "Estado", "Evidencia", "Remediación"]
    ]
    for dev_comp in compliance_report.get("devices", []):
        if not dev_comp["checks"]:
            sheet_compliance.append(
                [
                    dev_comp["device"],
                    dev_comp["host"],
                    dev_comp["protocol"],
                    0.0,
                    "Sin backup",
                    "Evaluación pendiente",
                    "-",
                    "N/A",
                    "Sin archivo de backup disponible",
                    "Ejecuta un backup primero",
                ]
            )
            continue
        for chk in dev_comp["checks"]:
            sheet_compliance.append(
                [
                    dev_comp["device"],
                    dev_comp["host"],
                    dev_comp["protocol"],
                    dev_comp["score_pct"],
                    dev_comp["grade"],
                    chk["Control"],
                    chk["Severidad"],
                    chk["Estado"],
                    chk["Evidencia"],
                    chk["Remediación"],
                ]
            )

    # Hoja 4: Auditoría de Cambios
    sheet_audit: list[list[Any]] = [
        ["Fecha", "Operador", "Acción", "Equipo", "Protocolo", "Estado", "Duración (ms)", "Diff", "Detalle"]
    ]
    for ev in audit_events[:250]:
        sheet_audit.append(
            [
                ev.get("timestamp", ""),
                ev.get("actor", ""),
                ev.get("action", ""),
                ev.get("device", ""),
                ev.get("protocol", ""),
                ev.get("status", ""),
                ev.get("duration_ms", 0),
                ev.get("diff_summary", ""),
                ev.get("message", ""),
            ]
        )

    sheets = [
        ("Resumen_Ejecutivo", sheet_summary),
        ("Inventario_y_Salud", sheet_inventory),
        ("Cumplimiento_Hardening", sheet_compliance),
        ("Auditoria_Cambios", sheet_audit),
    ]

    try:
        return _write_xlsx_openpyxl(sheets)
    except ImportError:
        return _write_xlsx_stdlib(sheets)
