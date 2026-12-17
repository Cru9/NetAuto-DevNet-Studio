# Ejercicios Prácticos de Automatización de Red — NetAuto DevNet Studio

Esta guía permite probar y demostrar paso a paso las capacidades de **NetAuto DevNet Studio** en **Modo Demo** (`.\iniciar_demo.bat` en Windows o `NETAUTO_DEMO_MODE=true streamlit run app.py` en Linux/macOS), sin necesidad de tener switches físicos conectados.

**Credenciales Demo:**
- **Administrador:** `admin` / `DevNet#Demo2026`
- **Operador NOC:** `operador` / `DevNet#Oper2026`
- **Auditor (Lectura):** `auditor` / `DevNet#View2026`

---

## Ejercicio 1 — Gobernanza de Inventario, Telnet e Importación Masiva (CSV/Excel)
**Objetivo:** Entender cómo Pydantic bloquea datos inválidos antes de guardarlos y cómo auditar equipos legados con Telnet.

1. Inicia sesión como **`admin`** y entra a **Inventario de red**.
2. Observa la alerta superior que identifica automáticamente a `sw-legado-sf300-02` por usar **Telnet sin cifrar (puerto 23)**.
3. Haz clic en **Inspeccionar** en cualquier fila para abrir el panel lateral con sus propiedades técnicas y últimos eventos.
4. Abre **Importación masiva de inventario (CSV / Excel .xlsx)**:
   - Descarga la plantilla CSV (`plantilla_inventario.csv`).
   - Edita una fila poniendo una IP inválida (ej. `999.999.1.1`) o un nombre con espacios.
   - Sube el archivo y observa cómo la vista previa marca exactamente qué filas son `NUEVO`, `OMITIR` y `ERROR` antes de escribir en `inventory.yaml`.

---

## Ejercicio 2 — Un Solo Intent, 4 Tecnologías (CLI, RESTCONF y NETCONF)
**Objetivo:** Comprobar el concepto clave de **Model-Driven & Intent-Based Networking (NetDevOps)**.

1. Ve a **Despliegue de VLANs**.
2. En la tabla editable del Intent, intenta agregar una VLAN duplicada o un nombre con espacios (ej. `RED INVITADOS`): observa cómo la validación estilo YANG bloquea el guardado y el despliegue.
3. Corrige el nombre (ej. `VLAN 350` -> `RED_INVITADOS`) y revisa las 5 pestañas de traducción automática:
   - **Intent (JSON)**
   - **Cisco SF300 (CLI)** (`vlan database` + `interface vlan`)
   - **Huawei S5735 (CLI)** (`vlan 350` + `description`)
   - **RESTCONF (JSON)** (`Cisco-IOS-XE-vlan:vlan-list`)
   - **NETCONF (XML)** (`<config>` + `<native>` + `<vlan-list>`)
4. Observa que el botón **Aplicar cambios en equipos** exige marcar la confirmación explícita del plan *Dry-Run*.

---

## Ejercicio 3 — Configuración Segura de Puertos y Protección de Uplinks
**Objetivo:** Verificar las salvaguardas contra caídas accidentales en switches de producción.

1. Entra a **Configuración de puertos**.
2. Selecciona `sw-acceso-sf300-01` (Cisco SF300), elige modo **Access**, VLAN `100` y observa los comandos generados (`switchport mode access`, `spanning-tree portfast`).
3. Cambia a `sw-distribucion-s5735-01` (Huawei S5735), elige modo **Trunk**, VLANs `10,100-105,200`: observa cómo traduce automáticamente el rango a sintaxis Huawei (`port trunk allow-pass vlan 10 100 to 105 200`).
4. Escribe `Eth-Trunk1` en **Interfaz física** o `UPLINK_CORE` en **Descripción**: verás activarse automáticamente la alerta **Protección de Uplink activada** y la casilla de **DOBLE CONFIRMACIÓN**.

---

## Ejercicio 4 — Auditoría de Hardening (%) y Reporte Ejecutivo Excel (`.xlsx`)
**Objetivo:** Evaluar la postura de seguridad de la flota y generar un entregable gerencial.

1. Ve a **Cumplimiento y reportes Excel**.
2. Revisa el gráfico ECharts y la tabla resumen:
   - `sw-distribucion-s5735-01` y `sw-acceso-sf300-01` cumplen con los 8 controles (**100%**).
   - `sw-legado-sf300-02` aparece en estado **Crítico** por tener Telnet, HTTP sin cifrar y SNMP `public`.
3. Abre el desplegable de `sw-legado-sf300-02` para ver las evidencias y los comandos exactos de remediación.
4. Haz clic en **Descargar Excel (`.xlsx`)** y ábrelo en Excel o LibreOffice para inspeccionar las 4 hojas formateadas (`Resumen_Ejecutivo`, `Inventario_y_Salud`, `Cumplimiento_Hardening`, `Auditoria_Cambios`).

---

## Ejercicio 5 — Diff Visual, Rollback Controlado y Configuration Drift
**Objetivo:** Analizar cambios de configuración entre snapshots y preparar una reversión segura.

1. Entra a **Backups, diff y rollback**.
2. Selecciona `sw-acceso-sf300-01`: compara `2026-12-16_02-00-00.cfg` contra `2026-12-10_02-00-00.cfg` para ver en rojo/verde las líneas de la VLAN 200 agregada.
3. Despliega **Rollback controlado de VLANs hacia `2026-12-10_02-00-00.cfg`** para ver el plan *Dry-Run* generado automáticamente a partir del snapshot anterior.
4. Ve a **Programación, Drift y Telegram** y revisa el evento precargado de **Configuration Drift** en `sw-legado-sf300-02` (VLAN 300 agregada fuera de la plataforma) junto con su diff.

---

## Ejercicio 6 — Control de Acceso RBAC, Permisos Granulares y Auditoría Forense
**Objetivo:** Comprobar la separación de privilegios y la trazabilidad completa en SQLite.

1. Como `admin`, ve a **Usuarios y permisos** y revisa las 3 cuentas demo (`admin`, `operador`, `auditor`) y el catálogo de **16 permisos granulares**.
2. Crea un usuario de prueba con rol **Personalizado** (por ejemplo, solo con `overview:read`, `inventory:read` y `mac:search`).
3. Haz clic en **Salir** en la barra lateral e inicia sesión con **`auditor`** (`DevNet#View2026`):
   - Verifica que en la barra lateral **desaparecen** los módulos de escritura (*Despliegue de VLANs*, *Configuración de puertos*, *Programación/Drift* y *Usuarios y permisos*).
   - Verifica que en **Cliente RESTCONF y auditoría** el selector HTTP solo permite **`GET`** y todos los eventos de login y operaciones aparecen registrados en SQLite.
