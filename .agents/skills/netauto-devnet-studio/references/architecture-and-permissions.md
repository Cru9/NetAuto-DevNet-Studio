# NetAuto DevNet Studio — Architecture & Permissions Reference

## Module Map

| File | Responsibility |
| :--- | :--- |
| `app.py` | Multipage entrypoint (`st.navigation`), sidebar profile/credentials, background scheduler init |
| `auth_rbac.py` | Local SQLite/`bcrypt` auth + OIDC (`st.login`/`st.user`), first-admin bootstrap, `require_permission` |
| `user_store.py` | SQLite WAL `logs/users.db`, `bcrypt` hashing, lockout (5 fails / 15m), revocable SHA-256 sessions |
| `models.py` | Pydantic schemas (`DeviceModel`, `VlanIntent`, `PortConfigModel`, `RestconfRequestModel`) |
| `drivers.py` | Netmiko (SSH/Telnet), RESTCONF, NETCONF, TextFSM parsers, TCP reachability, MAC finder, port config |
| `net_utils.py` | Atomic I/O, retries, backup pruning, Jinja2 templates, CSV/XLSX bulk inventory importer |
| `audit_logger.py` | SQLite WAL `logs/audit.db` forensic audit trail, SQL filters, dashboard stats |
| `compliance_engine.py` | 8-control multivendor hardening baseline & remediation hints |
| `excel_exporter.py` | 4-sheet executive `.xlsx` generator (`openpyxl` + pure-stdlib OpenXML fallback) |
| `notifier.py` | Telegram Bot API HTTPS notifier & `logs/automation_config.json` persistence |
| `scheduler_service.py` | Singleton background backup + Configuration Drift detection + Telegram triggers |
| `run_scheduled_backup.py` | Standalone CLI runner for Windows Task Scheduler / Linux cron |
| `ui_helpers.py` | `@st.cache_data` loaders, cache invalidation, `session > st.secrets > .env` credential resolver |

## 16 Granular Permissions (`user_store.py`)

- **Operaciones:** `overview:read`, `audit:execute`, `mac:search`, `compliance:read`
- **Inventario:** `inventory:read`, `inventory:write`
- **Cambios de red:** `deploy:execute`, `ports:configure`, `rollback:execute`
- **Respaldos:** `backup:read`, `backup:execute`
- **API / Laboratorio:** `restconf:read`, `restconf:write`
- **Gobernanza:** `logs:read`, `automation:manage`, `users:manage`

## Supported Transports & Netmiko Mapping

| `device_type` | Allowed `transport` | Default Port | Netmiko Driver |
| :--- | :--- | :---: | :--- |
| `cisco_s300` | `ssh`, `telnet` | 22 / 23 | `cisco_s300` / `cisco_s300_telnet` |
| `huawei` | `ssh`, `telnet` | 22 / 23 | `huawei` / `huawei_telnet` |
| `iosxe_restconf` | `https` | 443 | `requests` (YANG JSON) |
| `iosxe_netconf` | `netconf`, `ssh` | 830 | `ncclient` (YANG XML) |

## Local Runtime Data Files (Gitignored & Dockerignored)

- `logs/users.db` — User accounts (`bcrypt` hashes) and active/revoked session tokens
- `logs/audit.db` (+ `logs/audit_log.jsonl`) — All network, drift, Telegram, and IAM audit events
- `logs/automation_config.json` — Backup schedule & Telegram Bot Token / Chat ID
- `backups/<device>/*.cfg` & `backups/latest/<device>.cfg` — Running-config snapshots and unified diffs
- `.streamlit/secrets.toml` / `.env` — OIDC `[auth]`, `[rbac]`, and device credentials
