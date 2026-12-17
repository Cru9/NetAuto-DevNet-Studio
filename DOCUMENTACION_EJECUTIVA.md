# Documento Ejecutivo — NetAuto DevNet Studio `v1.0.0`

**Plataforma Corporativa de Automatización, Monitoreo, Cumplimiento y Gobierno de Red Multivendor**  
**Propietario / Autor:** [Cru9](https://github.com/Cru9) · **Versión:** `1.0.0`

---

## 1. Resumen Ejecutivo

**NetAuto DevNet Studio** es una plataforma web y CLI orientada a operación en producción (NOC / Ingeniería de Red) diseñada para centralizar, estandarizar y auditar la administración de infraestructura de red heterogénea, con soporte nativo para **Cisco Small Business (SF300)**, **Huawei VRP v5 (S5735-S24T4XE)** y equipos **Cisco IOS-XE (RESTCONF / NETCONF)**.

### Valor estratégico y beneficios operativos
- **Cero errores de sintaxis multivendor:** un mismo *Intent* declarativo (VLANs o configuración de puertos) se valida antes de tocar la red y se traduce automáticamente a CLI (Cisco SF300 / Huawei), JSON (RESTCONF) o XML (NETCONF).
- **Control de cambios con mitigación de riesgo:** cada modificación ejecuta plan *Dry-Run* previo, backup automático anterior al cambio, validación estricta post-cambio (TextFSM / YANG), *diff* real de configuración y capacidad de *rollback* controlado.
- **Visibilidad operativa y cumplimiento inmediato:** monitoreo paralelo de conectividad/latencia, localización física de equipos por dirección MAC, calificación de *hardening* (%) por switch y exportación ejecutiva a Excel (`.xlsx`) lista para dirección y auditorías.
- **Vigilancia proactiva 24/7:** respaldos automáticos programados con detección de cambios no autorizados (*Configuration Drift*) y alertas instantáneas por **Telegram**.
- **Gobernanza y seguridad institucional:** acceso protegido con usuarios locales (`bcrypt` + bloqueo contra fuerza bruta + sesiones revocables) u **OIDC corporativo**, 16 permisos granulares por usuario y bitácora forense en **SQLite**.

---

## 2. Arquitectura General del Sistema

```mermaid
flowchart LR
    U["Usuarios NOC / Admin"] --> P["Caddy Reverse Proxy (HTTPS / TLS)"]
    P --> UI["Streamlit 1.68 (11 Módulos Multipágina)"]
    UI --> IAM["Autenticación y RBAC (bcrypt + OIDC + 16 Permisos)"]
    UI --> ENG["Motor Multiprotocolo Concurrente (drivers.py)"]
    UI --> COMP["Motor Hardening & Excel (.xlsx)"]
    SCH["Programador de Backups & Drift"] --> ENG
    SCH --> TG["Notificador Telegram Bot API"]
    ENG --> NET1["Cisco SF300 (SSH / Telnet)"]
    ENG --> NET2["Huawei S5735 VRP5 (SSH / Telnet)"]
    ENG --> NET3["Cisco IOS-XE (RESTCONF / NETCONF)"]
    IAM --> DB1["SQLite WAL: logs/users.db"]
    ENG --> DB2["SQLite WAL: logs/audit.db"]
    ENG --> FS["Backups Atómicos (.cfg / .diff) + YAML"]
```

### Stack tecnológico principal
- **Interfaz web:** Streamlit 1.68 (arquitectura multipágina `st.navigation`, tema dual claro/oscuro, gráficos Apache ECharts 6.1, tablas interactivas).
- **Conectividad de red:** Netmiko (SSH y Telnet legado), `requests` (RESTCONF HTTPS/JSON), `ncclient` (NETCONF SSH:830/XML), `ntc-templates` / `TextFSM` para parseo estructurado, `Jinja2` para plantillas multivendor y `ThreadPoolExecutor` para concurrencia.
- **Validación y persistencia:** Pydantic v2 (validación estilo YANG), SQLite en modo WAL (`logs/audit.db` y `logs/users.db`), escritura atómica de archivos YAML y retención automática de snapshots.
- **Seguridad y despliegue:** `bcrypt` (cost 12), OIDC (`st.login`/`st.user`), `Dockerfile` con usuario no root + `HEALTHCHECK` y `docker-compose.yml` con proxy HTTPS Caddy.

---

## 3. Alcance de Dispositivos y Protocolos Soportados

| Plataforma | Protocolo / Transporte | Puerto por defecto | Capacidades principales |
| :--- | :--- | :---: | :--- |
| **Cisco SF300** | SSH (`cisco_s300`) y Telnet legado (`cisco_s300_telnet`) | 22 / 23 | Backups, Diff, Auditoría, VLANs, Puertos Access/Trunk, Buscador MAC, Hardening, Rollback |
| **Huawei S5735 VRP5** | SSH (`huawei`) y Telnet legado (`huawei_telnet`) | 22 / 23 | Backups, Diff, Auditoría, VLANs, Puertos Access/Trunk, Buscador MAC, Hardening, Rollback |
| **Cisco IOS-XE (RESTCONF)** | HTTPS + YANG/JSON | 443 | Backups, Diff, Auditoría, VLANs (PATCH + verificación GET), Buscador MAC, Cliente RESTCONF, Rollback |
| **Cisco IOS-XE (NETCONF)** | SSH:830 + YANG/XML | 830 | Backups, Diff, Auditoría, VLANs (`candidate` + `validate` + `confirmed-commit` verificado), Rollback |

> **Nota de seguridad sobre Telnet:** El soporte Telnet se incluye exclusivamente para switches legados o fases de migración. La plataforma etiqueta visiblemente cada equipo Telnet como *sin cifrar*, emite alertas en el inventario y lo penaliza en la auditoría de cumplimiento (*Hardening*).

---

## 4. Descripción Ejecutiva por Módulo (11 Módulos)

### Sección: Operaciones

#### 1. Panel general (`app_pages/overview.py`)
![Panel general ejecutivo](docs/screenshots/02_panel_general.png)
- **Qué hace:** Ofrece la vista ejecutiva consolidada del estado de la red y de la operación diaria.
- **Qué puede hacer el usuario:**
  - Consultar 4 KPIs globales: equipos registrados (incluyendo conteo Telnet), cobertura de backups, tasa de éxito operativa y eventos auditados.
  - Ejecutar el **Monitor Online/Offline y Latencia en vivo**, que sondea en paralelo el puerto real de cada equipo (`22`, `23`, `443`, `830`) y grafica la latencia TCP en milisegundos (ECharts).
  - Visualizar la distribución de inventario por plataforma y el historial de actividad por acción (exitosas vs. errores).
  - Revisar la tabla de salud operativa consolidada por switch y saltar en un clic a los módulos clave.

#### 2. Inventario de red (`app_pages/inventory.py`)
- **Qué hace:** Gestiona la fuente única de verdad del parque de switches (`inventory.yaml`).
- **Qué puede hacer el usuario:**
  - Buscar equipos en vivo por nombre/IP/grupo y filtrar por sitio, plataforma o tipo de transporte (`SSH`, `Telnet`, `HTTPS`, `NETCONF`).
  - Sondear conectividad desde el inventario y abrir el **panel lateral de inspección** por equipo (propiedades técnicas, seguridad TLS/SSH, últimos eventos y eliminación segura).
  - Dar de alta equipos individuales con validación Pydantic estricta y selección explícita de transporte SSH/Telnet.
  - Realizar **Importación masiva desde CSV o Excel (`.xlsx`)**: incluye descarga de plantilla CSV, validación fila por fila con vista previa de errores, política para duplicados (*Omitir* o *Actualizar*), guardado atómico y registro en auditoría.

#### 3. Despliegue de VLANs (`app_pages/deploy_vlans.py`)
- **Qué hace:** Aplica el ciclo completo NetDevOps (*Intent -> Validación -> Traducción -> Canary -> Verificación -> Post-Diff*) para aprovisionamiento de VLANs.
- **Qué puede hacer el usuario:**
  - Editar el catálogo declarativo de VLANs (`config_vars/vlans.yaml`) con validación inmediata de rangos (2..4094), duplicados y nombres sin espacios.
  - Inspeccionar la traducción exacta en 5 formatos: Intent JSON, CLI Cisco SF300, CLI Huawei S5735, payload RESTCONF JSON y RPC NETCONF XML.
  - Ejecutar despliegues controlados tipo **Canary** con backup previo obligatorio, parada **Fail-Fast**, guardado opcional en startup/flash y `confirmed-commit` verificado en NETCONF.
  - Revisar la tabla de resultados persistente, las VLANs verificadas mediante parser estricto (NTC-Templates/TextFSM) y el **diff real post-cambio**. Notifica automáticamente por Telegram si está habilitado.

#### 4. Configuración de puertos (`app_pages/port_config.py`)
- **Qué hace:** Automatiza la configuración de interfaces físicas en Cisco SF300 y Huawei S5735 con protecciones contra caídas accidentales.
- **Qué puede hacer el usuario:**
  - Configurar puertos en modo **Access** (VLAN + PortFast/Edged-Port) o **Trunk** (VLANs permitidas + VLAN nativa/PVID), descripción y estado administrativo (**Up / Down**).
  - Visualizar el plan *Dry-Run* exacto antes de aplicar.
  - **Protección automática de Uplinks:** si la interfaz (`Po*`, `Eth-Trunk*`, `XGigabit*`) o su descripción (`uplink`, `core`, `trunk`, `firewall`) sugiere un enlace crítico, el sistema muestra una alerta de alto riesgo y exige **doble confirmación explícita**.
  - Ejecutar con backup previo automático y revisar el diff post-cambio.

#### 5. Backups, diff y rollback (`app_pages/backups.py`)
![Backups y Diff visual](docs/screenshots/04_backups_diff.png)
- **Qué hace:** Respalda configuraciones en paralelo, mantiene historial con retención automática y permite revertir cambios.
- **Qué puede hacer el usuario:**
  - Lanzar backups concurrentes configurando el número de hilos paralelos (1 a 10) con retención automática de los últimos 50 snapshots por switch.
  - Comparar cualquier par de versiones históricas con **diff unificado** (`-` eliminado / `+` agregado), inspeccionar configuraciones completas y descargar archivos `.cfg`.
  - Preparar y ejecutar un **Rollback controlado de VLANs** a partir de cualquier backup histórico, con vista previa del plan *Dry-Run*, respaldo previo y verificación posterior.

#### 6. Auditoría de solo lectura (`app_pages/audit.py`)
- **Qué hace:** Recolecta diagnóstico técnico sin riesgo de modificación en múltiples equipos simultáneamente.
- **Qué puede hacer el usuario:**
  - Consultar en paralelo versión de firmware, tabla de VLANs y estado de interfaces.
  - Inspeccionar la **tabla estructurada de VLANs parseadas** (TextFSM/regex) junto con las salidas crudas por switch.
  - Exportar el resumen consolidado de auditoría en formato **CSV**.

#### 7. Buscador MAC / Puerto (`app_pages/mac_finder.py`)
- **Qué hace:** Acelera la localización física de dispositivos finales (PCs, teléfonos IP, impresoras, APs) en toda la red.
- **Qué puede hacer el usuario:**
  - Ingresar una dirección MAC en cualquier formato (`AA:BB:CC:DD:EE:FF`, `aabb-ccdd-eeff`, `aabb.ccdd.eeff` o un sufijo parcial de mínimo 4 dígitos hex).
  - Consultar switches en paralelo por sitio o flota completa (SSH, Telnet o RESTCONF).
  - Identificar switch, VLAN, puerto físico y **clasificación automática del puerto** (*Puerto de acceso (1 MAC)* frente a *Posible Uplink/Trunk (N MACs)*), con exportación a CSV.

#### 8. Cumplimiento y reportes Excel (`app_pages/compliance_reports.py`)
![Auditoría de Cumplimiento y Excel](docs/screenshots/03_cumplimiento_excel.png)
- **Qué hace:** Evalúa la postura de seguridad (*Hardening %*) de la red y genera informes ejecutivos listos para entrega institucional.
- **Qué puede hacer el usuario:**
  - Auditar cada switch contra **8 controles de seguridad**: SSH activo, Telnet deshabilitado, HTTP inseguro deshabilitado, ausencia de comunidades SNMP `public`/`private`, autenticación AAA, NTP/SNTP, Syslog remoto y Banner legal.
  - Evaluar de forma instantánea sobre el último backup o descargando la configuración en vivo.
  - Revisar el porcentaje de cumplimiento en gráfico ECharts, la calificación (*Cumple* >=85%, *Atención* 60–84%, *Crítico* <60%) y los comandos de **remediación sugerida** por cada control fallido.
  - Descargar un **libro Excel (`.xlsx`) ejecutivo de 4 hojas**: `Resumen_Ejecutivo`, `Inventario_y_Salud`, `Cumplimiento_Hardening` y `Auditoria_Cambios`.

---

### Sección: Administración y auditoría

#### 9. Programación, Drift y Telegram (`app_pages/automation_alerts.py` + `run_scheduled_backup.py`)
- **Qué hace:** Automatiza la vigilancia continua de configuraciones y el envío de alertas proactivas.
- **Qué puede hacer el usuario:**
  - Activar el **programador de backups en segundo plano** (por intervalo de horas o diario a hora fija, ej. `02:00`).
  - Detectar automáticamente **Configuration Drift** (cambios realizados en switches por fuera de la plataforma), guardar el `diff` en SQLite y consultarlo en el historial de Drift.
  - Configurar un **Bot de Telegram** (`Bot Token` y `Chat ID`), elegir qué eventos alertar (Drift, fallo de backup, despliegues) y enviar mensajes de prueba en un clic.
  - Ejecutar el mismo ciclo desde el Programador de tareas de Windows o `cron` mediante `python run_scheduled_backup.py`.

#### 10. Cliente RESTCONF y auditoría (`app_pages/lab_logs.py`)
- **Qué hace:** Proporciona interacción directa validada con APIs RESTCONF (YANG) y exploración forense de toda la bitácora del sistema.
- **Qué puede hacer el usuario:**
  - Ejecutar peticiones RESTCONF (`GET` para lectura; `PATCH`/`POST`/`PUT`/`DELETE` restringidos al permiso `restconf:write` con confirmación explícita y validación de ruta `/restconf/`).
  - Consultar la bitácora SQLite (`logs/audit.db`) con filtros por texto libre, acción, equipo y estado (`OK`/`ERROR`), incluyendo duración, operador y resumen de diff, y exportar en **CSV** o **JSON**.

#### 11. Usuarios y permisos (`app_pages/users_admin.py` + `auth_rbac.py`)
![Gestión de Usuarios y Permisos](docs/screenshots/05_usuarios_permisos.png)
- **Qué hace:** Administra el ciclo de vida completo de identidades y control de acceso granular (IAM).
- **Qué puede hacer el usuario:**
  - Crear cuentas con plantilla de rol (*Lectura*, *Operador*, *Administrador* o *Personalizado*), ajustar individualmente los **16 permisos granulares** y generar contraseñas seguras con un clic.
  - Gestionar usuarios desde un panel lateral: editar perfil/permisos, activar/desactivar cuentas, **desbloquear cuentas bloqueadas por fuerza bruta**, restablecer contraseñas con cambio obligatorio al primer acceso, **revocar sesiones activas** al instante y eliminar cuentas (con protección permanente del último Administrador activo).
  - Permite a cada usuario rotar su propia contraseña y cerrar sesión desde la barra lateral.

---

## 5. Matriz de Roles y Permisos Granulares (16 Permisos)

| Permiso | Categoría | Lectura (Viewer) | Operador | Administrador |
| :--- | :--- | :---: | :---: | :---: |
| `overview:read` — Ver panel general y monitor en vivo | Operaciones | Sí | Sí | Sí |
| `inventory:read` — Consultar inventario de equipos | Inventario | Sí | Sí | Sí |
| `inventory:write` — Alta, baja e importación CSV/Excel | Inventario | No | No | Sí |
| `deploy:execute` — Desplegar VLANs | Cambios de red | No | Sí | Sí |
| `ports:configure` — Configurar puertos Access/Trunk | Cambios de red | No | Sí | Sí |
| `backup:read` — Ver historial, diffs y descargar `.cfg` | Respaldos | Sí | Sí | Sí |
| `backup:execute` — Ejecutar backups concurrentes | Respaldos | No | Sí | Sí |
| `rollback:execute` — Ejecutar rollback de VLANs | Cambios de red | No | Sí | Sí |
| `audit:execute` — Ejecutar auditorías de solo lectura | Operaciones | Sí | Sí | Sí |
| `mac:search` — Buscador global MAC / Puerto | Operaciones | Sí | Sí | Sí |
| `compliance:read` — Auditoría Hardening y Excel `.xlsx` | Operaciones | Sí | Sí | Sí |
| `restconf:read` — Consultas RESTCONF (`GET`) | Laboratorio / API | Sí | Sí | Sí |
| `restconf:write` — Escritura RESTCONF (`PATCH/POST/DELETE`) | Laboratorio / API | No | No | Sí |
| `logs:read` — Consultar y exportar auditoría SQLite | Gobernanza | Sí | Sí | Sí |
| `automation:manage` — Backups programados, Drift y Telegram | Gobernanza | No | No | Sí |
| `users:manage` — Administración de usuarios y permisos | Gobernanza | No | No | Sí |

> Además de los 3 roles predefinidos, cualquier usuario puede asignarse al rol **Personalizado** combinando exactamente los permisos que su puesto requiera.

---

## 6. Modelo de Seguridad y Operación en Producción

### Controles de seguridad implementados
- **Criptografía de credenciales:** hashes `bcrypt` con sal única por usuario (cost 12); política mínima de 10 caracteres (mayúscula, minúscula, dígito y símbolo); cero contraseñas hardcodeadas.
- **Defensa contra fuerza bruta y secuestro de sesión:** bloqueo automático de 15 minutos tras 5 fallos consecutivos; sesiones almacenadas en servidor (hash SHA-256) con expiración de 8 horas y revocación inmediata.
- **Compatibilidad corporativa OIDC:** soporta inicio de sesión único (Microsoft Entra ID, Google Workspace, Okta, Keycloak) mediante `.streamlit/secrets.toml`.
- **Protección de secretos:** `.env`, `.streamlit/secrets.toml`, `logs/`, `backups/` y `reports/` están excluidos de Git (`.gitignore`) y de la imagen Docker (`.dockerignore`).
- **Despliegue endurecido:**
  - En Windows: `.\start_prod.ps1` (oculta stack traces al navegador con `showErrorDetails=none` y desactiva telemetría).
  - En servidor Linux/Docker: `docker compose up -d --build` (contenedor no root + `HEALTHCHECK` + proxy **Caddy HTTPS** con cabeceras `HSTS`, `X-Frame-Options: DENY` y `nosniff`).
- **Calidad verificada:** suite automatizada con **32 pruebas unitarias y de UI headless (`AppTest`)** y pipeline CI en `.github/workflows/ci.yml`.

---

## 7. Guía Rápida de Operación Recomendada

1. **Inicio de jornada (NOC):** abrir **Panel general** -> pulsar *Sondear equipos ahora* -> revisar switches Online/Offline y eventos de *Configuration Drift* en **Programación, Drift y Telegram**.
2. **Soporte a usuario final:** usar **Buscador MAC / Puerto** para ubicar el puerto exacto -> si se requiere cambiar de VLAN o habilitar/apagar el puerto, aplicar el cambio desde **Configuración de puertos** (con backup previo y diff automático).
3. **Cambios masivos de VLANs:** editar el Intent en **Despliegue de VLANs** -> revisar el *Dry-Run* -> aplicar primero en **1 switch Canary** -> validar diff post-cambio -> desplegar al resto del sitio con *Fail-Fast* activo.
4. **Reporte a dirección / auditoría mensual:** entrar a **Cumplimiento y reportes Excel** -> ejecutar auditoría de hardening -> pulsar **Descargar Excel (`.xlsx`)** y entregar el libro multi-hoja.
