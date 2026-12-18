# NetAuto DevNet Studio `v1.0.0`

[![Live Demo](https://static.streamlit.io/badges/streamlit_badge_black_white.svg)](https://netauto-devnet-studio-8u6eetnhufr8wyjnxag9ql.streamlit.app/)
[![CI](https://github.com/Cru9/NetAuto-DevNet-Studio/actions/workflows/ci.yml/badge.svg)](https://github.com/Cru9/NetAuto-DevNet-Studio/actions/workflows/ci.yml)
![Version](https://img.shields.io/badge/Version-1.0.0-1D4ED8)
![Author](https://img.shields.io/badge/Author-Cru9-0F172A?logo=github)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-1.68%2B-FF4B4B?logo=streamlit&logoColor=white)
![Pydantic](https://img.shields.io/badge/Pydantic-v2-E92063?logo=pydantic&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-WAL-003B57?logo=sqlite&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Caddy%20HTTPS-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

**NetAuto DevNet Studio** es una plataforma profesional de **automatización, monitoreo NOC, cumplimiento (*Hardening*) y gobierno de red multivendor** construida en Python. Unifica bajo un mismo flujo *NetDevOps* la gestión de switches **Cisco Small Business (SF300)**, **Huawei VRP v5 (S5735)** y equipos **Cisco IOS-XE (RESTCONF / NETCONF)**.

> **Demo Online (sin instalar nada):** Prueba la plataforma interactiva ahora mismo en **[NetAuto DevNet Studio — Live Demo](https://netauto-devnet-studio-8u6eetnhufr8wyjnxag9ql.streamlit.app/)** (modo simulación con cuentas demo integradas en la pantalla de login).

> **¿Qué demuestra este proyecto?** Cómo aplicar principios reales de **NetDevOps e Ingeniería de Red Programable** en producción: *Source of Truth* declarativo, validación estricta estilo YANG (Pydantic), traducción multivendor (Jinja2 / JSON / XML), despliegues Canary con *Dry-Run*, verificación real con NTC-Templates/TextFSM, detección de *Configuration Drift*, alertas por Telegram, IAM con `bcrypt` + 16 permisos granulares y auditoría forense en SQLite.

---

## Vista Previa de la Plataforma

### 1. Inicio de sesión seguro (IAM local `bcrypt` + OIDC)
![Pantalla de Login Demo](docs/screenshots/01_login_demo.png)

### 2. Panel general ejecutivo (KPIs, Monitor Online/Offline y gráficos ECharts)
![Panel general con KPIs y gráficos ECharts](docs/screenshots/02_panel_general.png)

### 3. Auditoría de Cumplimiento (*Hardening %*) y Reporte Excel `.xlsx`
![Cumplimiento Hardening y Exportación Excel](docs/screenshots/03_cumplimiento_excel.png)

### 4. Backups concurrentes, Diff visual unificado y Rollback controlado
![Backups y comparador Diff visual](docs/screenshots/04_backups_diff.png)

### 5. Gestión de Usuarios, Roles y 16 Permisos Granulares (RBAC)
![Administración de Usuarios y Permisos](docs/screenshots/05_usuarios_permisos.png)

---

## Arquitectura General

```mermaid
flowchart LR
    U["Operadores / Auditores / Admin"] --> P["Caddy Reverse Proxy (HTTPS / TLS)"]
    P --> UI["Streamlit 1.68 (11 Módulos Multipágina + ECharts)"]
    UI --> IAM["IAM & RBAC (bcrypt + OIDC + 16 Permisos)"]
    UI --> ENG["Motor Multiprotocolo Concurrente (drivers.py)"]
    UI --> COMP["Hardening % & Exportador Excel (.xlsx)"]
    SCH["Programador Backups & Drift"] --> ENG
    SCH --> TG["Notificador Telegram Bot API"]
    ENG --> SW1["Cisco SF300 (SSH / Telnet)"]
    ENG --> SW2["Huawei S5735 VRP5 (SSH / Telnet)"]
    ENG --> SW3["Cisco IOS-XE (RESTCONF / NETCONF)"]
    IAM --> DB1["SQLite WAL: logs/users.db"]
    ENG --> DB2["SQLite WAL: logs/audit.db"]
```

---

## Inicio Rápido en Modo Demo (para probar y hacer ejercicios)

### Opción A: Probar Online en el Navegador (Recomendado)
Abre directamente la demo desplegada en Streamlit Community Cloud sin instalar nada:
- **URL:** https://netauto-devnet-studio-8u6eetnhufr8wyjnxag9ql.streamlit.app/

### Opción B: Ejecutar en Local
Si clonas este repositorio desde GitHub y quieres **probar todos los módulos, ver gráficos, diffs, reportes Excel, auditoría y practicar ejercicios sin necesidad de switches físicos**, activa el **Modo Demo opt-in**:

### 1. Clonar e instalar
```bash
git clone https://github.com/Cru9/NetAuto-DevNet-Studio.git
cd netauto-devnet-studio
python -m venv .venv
```

**Windows (PowerShell):**
```powershell
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

**Linux / macOS:**
```bash
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### 2. Arrancar en Modo Demo (precarga usuarios, backups, diffs y logs)

**Windows (doble clic o PowerShell):**
```powershell
.\iniciar_demo.bat
```

**Linux / macOS:**
```bash
NETAUTO_DEMO_MODE=true python seed_demo.py
NETAUTO_DEMO_MODE=true streamlit run app.py
```

Abre **http://127.0.0.1:8501** e inicia sesión con cualquiera de las cuentas de demostración (visibles automáticamente en la pantalla de login cuando `NETAUTO_DEMO_MODE=true`):

| Rol | Usuario | Contraseña Demo | Permisos activos |
| :--- | :--- | :--- | :---: |
| **Administrador** | `admin` | `DevNet#Demo2026` | 16 / 16 (acceso total + Usuarios y permisos) |
| **Operador NOC** | `operador` | `DevNet#Oper2026` | 12 / 16 (VLANs, Puertos, Backups, Rollback, MAC) |
| **Auditor (Lectura)** | `auditor` | `DevNet#View2026` | 8 / 16 (solo lectura, Compliance, Excel, Logs) |

> **Importante:** Las cuentas demo **solo** se crean si `NETAUTO_DEMO_MODE=true` está habilitado. En modo Producción normal no existe ninguna contraseña por defecto; el sistema muestra un asistente seguro para crear tu primer Administrador.

---

## Ejercicios Prácticos Guiados (Laboratorio NetDevOps)

Incluimos una guía paso a paso con **6 ejercicios prácticos** en **[EJERCICIOS_DEVNET.md](EJERCICIOS_DEVNET.md)** para aprender y demostrar:
1. Validación estricta de inventario e importación masiva CSV/Excel.
2. Traducción de un mismo Intent de VLANs a CLI (Cisco SF300 / Huawei), RESTCONF JSON y NETCONF XML.
3. Configuración segura de puertos Access/Trunk y prueba de la **Protección anti-caída de Uplinks**.
4. Auditoría de *Hardening (%)* y descarga de reporte ejecutivo multi-hoja en **Excel (`.xlsx`)**.
5. Comparación visual de backups (*Diff*), preparación de *Rollback* y análisis de *Configuration Drift*.
6. Control de acceso **RBAC**, pruebas de bloqueo por fuerza bruta y trazabilidad en **SQLite**.

---

## Módulos de la Plataforma (11 Páginas)

| # | Módulo | Descripción |
| :-: | :--- | :--- |
| 1 | **Panel general** | KPIs ejecutivos, **Monitor Online/Offline + Latencia TCP en vivo**, gráficos ECharts y tabla de salud por equipo. |
| 2 | **Inventario de red** | Filtros en vivo, soporte **SSH y Telnet (legado)** con alertas, panel lateral de inspección e **importación masiva CSV/Excel `.xlsx`**. |
| 3 | **Despliegue de VLANs** | Editor de Intent estilo YANG, vista previa en 5 formatos, Canary + Fail-Fast, verificación TextFSM/YANG y diff post-cambio. |
| 4 | **Configuración de puertos** | Puertos Access/Trunk, descripción, STP PortFast/Edged-Port, Up/Down y **doble confirmación en uplinks críticos**. |
| 5 | **Backups, diff y rollback** | Respaldos concurrentes con retención (50 snapshots), comparador visual de diffs y rollback controlado de VLANs. |
| 6 | **Auditoría de solo lectura** | Recolección paralela de versión, VLANs parseadas (NTC-Templates/TextFSM) e interfaces con exportación CSV. |
| 7 | **Buscador MAC / Puerto** | Localización paralela de direcciones MAC en cualquier formato con detección automática de *Acceso* vs. *Uplink/Trunk*. |
| 8 | **Cumplimiento y reportes Excel** | Evaluación de **8 controles de Hardening (%)**, remediaciones sugeridas y descarga de libro **Excel `.xlsx` de 4 hojas**. |
| 9 | **Programación, Drift y Telegram** | Respaldos programados en segundo plano o CLI (`run_scheduled_backup.py`), detección de *Configuration Drift* y alertas por Telegram. |
| 10 | **Cliente RESTCONF y auditoría** | Peticiones RESTCONF validadas y explorador forense de `logs/audit.db` con filtros SQL y exportación CSV/JSON. |
| 11 | **Usuarios y permisos** | IAM local (`bcrypt` cost 12, lockout 5 intentos/15 min, sesiones revocables), 16 permisos granulares y soporte OIDC SSO. |

---

## Despliegue en Producción

### Opción A — Windows (nativo)
```powershell
# 1. Configura tus switches reales en inventory.yaml y credenciales en .env o .streamlit/secrets.toml
# 2. Inicia en modo producción endurecido:
.\start_prod.ps1
# O con doble clic:
.\iniciar_netauto.bat
```

### Opción B — Docker Compose + Caddy HTTPS (recomendado para servidor)
```bash
cp .streamlit/secrets.toml.example .streamlit/secrets.toml
docker compose up -d --build
```
- Contenedor no root (`netauto`) con `HEALTHCHECK` en `/_stcore/health`.
- Proxy inverso **Caddy** en puertos `80/443` con cabeceras de seguridad (`HSTS`, `X-Frame-Options: DENY`, `nosniff`).

---

## Pruebas Automatizadas y Documentación

```bash
# Ejecutar toda la suite (pruebas unitarias + Streamlit AppTest headless)
python -m unittest discover -s tests -v
```

- [DOCUMENTACION_EJECUTIVA.md](DOCUMENTACION_EJECUTIVA.md) — Explicación ejecutiva completa del sistema por módulo.
- [EJERCICIOS_DEVNET.md](EJERCICIOS_DEVNET.md) — 6 ejercicios prácticos paso a paso.
- [CHANGELOG.md](CHANGELOG.md) — Historial oficial de versiones (`v1.0.0`).
- [SECURITY.md](SECURITY.md) — Política de seguridad y separación Demo vs. Producción.
- [CONTRIBUTING.md](CONTRIBUTING.md) — Guía de contribución y estándares de código.

---

## Autor, Licencia y Aviso Legal

- **Autor / Propietario:** [Cru9](https://github.com/Cru9)
- **Versión:** `1.0.0`
- **Licencia:** [MIT](LICENSE)

> **Aviso de independencia y marcas registradas:** Este es un proyecto independiente de código abierto desarrollado desde cero por [Cru9](https://github.com/Cru9). No está afiliado, asociado, autorizado, patrocinado ni respaldado por Cisco Systems, Inc., Huawei Technologies Co., Ltd. ni ningún otro fabricante. Los nombres de productos, sistemas operativos y protocolos (como Cisco, IOS-XE, Huawei, VRP, RESTCONF, NETCONF, SSH) son marcas registradas o estándares de sus respectivos propietarios y se mencionan únicamente para describir compatibilidad técnica.
