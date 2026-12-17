# Changelog — NetAuto DevNet Studio

Todos los cambios relevantes de este proyecto se documentan en este archivo siguiendo [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y [Versionado Semántico](https://semver.org/lang/es/).

## [1.0.0] - 2026-12-17

**Autor:** [Cru9](https://github.com/Cru9)

### Agregado
- **Interfaz multipágina moderna (Streamlit 1.68):** 11 módulos dedicados (`st.navigation`), tema corporativo dual claro/oscuro (`.streamlit/config.toml`), gráficos nativos **Apache ECharts**, `@st.cache_data`, `@st.fragment` y atributos `alt=` accesibles.
- **Motor multivendor de producción (`drivers.py`):**
  - Soporte **Cisco SF300** (SSH y Telnet legado `cisco_s300_telnet`), **Huawei S5735 VRP5** (SSH y Telnet legado `huawei_telnet`), **Cisco IOS-XE RESTCONF** (HTTPS/JSON) y **Cisco IOS-XE NETCONF** (SSH:830/XML con `confirmed-commit` verificado).
  - Parseo estricto de VLANs y tablas MAC con **NTC-Templates / TextFSM** y fallback regex.
  - Despliegue declarativo de VLANs (*Intent -> Pydantic -> Dry-Run -> Canary/Fail-Fast -> Post-Diff*), configuración segura de puertos Access/Trunk con **protección anti-caída de Uplinks**, backups concurrentes con retención automática (50 snapshots) y rollback controlado.
- **Paquete NOC Operativo:**
  - Monitor Online/Offline y latencia TCP en vivo.
  - Buscador global de direcciones MAC / Puerto con clasificación *Acceso* vs. *Posible Uplink/Trunk*.
  - Importación masiva de inventario desde **CSV y Excel (`.xlsx`)** con validación Pydantic fila por fila.
- **Cumplimiento, Reportes y Alertas Proactivas:**
  - Auditoría de **Hardening (%)** sobre 8 controles institucionales con comandos de remediación.
  - Exportación ejecutiva a **Excel (`.xlsx`) multi-hoja** (4 pestañas formateadas).
  - Backups programados (segundo plano + `run_scheduled_backup.py`), detección de **Configuration Drift** y notificaciones por **Telegram Bot API**.
- **Seguridad e Identidad (IAM / RBAC):**
  - Autenticación local en SQLite WAL (`logs/users.db`) con hashes **`bcrypt` (cost 12)**, asistente inicial de primer Administrador, protección contra fuerza bruta (5 fallos / 15 min), sesiones revocables y **16 permisos granulares**.
  - Soporte opcional de **OIDC SSO** (`st.login` / `st.user`) y `st.secrets`.
  - Bitácora forense en SQLite WAL (`logs/audit.db`).
- **Despliegue, CI y Modo Demo para GitHub:**
  - `Dockerfile` (no root + `HEALTHCHECK`), `docker-compose.yml` + proxy **Caddy HTTPS**, `start_prod.ps1`, `iniciar_netauto.bat`, `iniciar_demo.bat`, `seed_demo.py`, `EJERCICIOS_DEVNET.md` y `DOCUMENTACION_EJECUTIVA.md`.
  - Suite de **33 pruebas automatizadas** (`unittest` / `pytest` + `AppTest`) y workflow CI en `.github/workflows/ci.yml`.
