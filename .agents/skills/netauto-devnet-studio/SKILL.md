---
name: netauto-devnet-studio
description: >-
  Project runbook and engineering standards for NetAuto DevNet Studio (multivendor
  network automation platform for Cisco SF300, Huawei S5735 VRP5, RESTCONF, and NETCONF).
  Use this skill whenever adding features, pages, vendor drivers, Jinja2 templates,
  permissions, compliance checks, or modifying authentication, backups, or deployment
  files in this repository.
---

# NetAuto DevNet Studio — Engineering & Operations Skill

This repository is a **100% production** multivendor network automation platform built on **Streamlit 1.68**, **Netmiko** (SSH & legacy Telnet), **RESTCONF**, **NETCONF**, **Pydantic v2**, and **SQLite (WAL)**.

Before making structural changes, consult [architecture-and-permissions.md](./references/architecture-and-permissions.md) for the complete module map, 16-permission RBAC matrix, and SQLite schemas.

## Non-Negotiable Engineering Rules

1. **No Simulation Mode:** This app is strictly production-only. Never reintroduce simulation toggles, fake mock switches in production UI, or hardcoded device/user credentials. Use `unittest.mock` inside `tests/` for offline testing.
2. **Strict Validation Before Network Writes:** Every user input that touches inventory, VLANs, ports, or RESTCONF must pass through a Pydantic model in `models.py` before rendering templates or opening connections.
3. **Safety Controls on Every Change Action:**
   - Show an exact **Dry-Run preview** before enabling execution.
   - Require an explicit user confirmation checkbox (and **double confirmation** if `is_potential_uplink()` is true).
   - Take an automatic pre-change backup, verify post-change state using strict parsers (`ntc_templates` / TextFSM or YANG JSON/XML — never naive substring checks), capture a post-change snapshot, compute unified diff, and log to `audit_logger.log_event()`.
4. **Atomic File Persistence & Closed SQLite Connections:**
   - Write YAML/JSON/config files exclusively through `net_utils.atomic_write_text()`.
   - Always access SQLite via the `@contextmanager` `_connect()` helpers in `audit_logger.py` and `user_store.py` (WAL mode, commit/rollback, guaranteed `conn.close()`). Keep `db_path: Path | None = None` so tests can patch `AUDIT_DB_FILE` / `USERS_DB_FILE` cleanly without touching production databases.
5. **Authentication & Granular RBAC:**
   - Every page under `app_pages/` must call `render_mode_strip()` and enforce its required permission via `require_permission("<perm>", ...)` (and be conditionally registered in `app.py`'s `st.navigation`).
   - Password hashing must use `bcrypt` (cost >= 12) via `user_store.py`; never store plaintext passwords or allow disabling/deleting the last active Administrator.
6. **Streamlit 1.68 Standards:**
   - Also follow the bundled `developing-with-streamlit` skill.
   - Never use `use_container_width`, `unsafe_allow_html`, `st.html` CSS hacks, or a global `page_title=` in `st.set_page_config`.
   - Pass meaningful `alt=` on every `st.dataframe`, `st.data_editor`, `st.table`, and `st.echarts_chart`.
   - Use Material Symbols icons (`:material/...:`), sentence casing, `@st.cache_data` with `ttl`, and `@st.fragment` for independent panels.

## Standard Procedures

### Adding a New Page / Module
1. Register any new granular permission in `user_store.py` (`PERMISSIONS_CATALOG` + `ROLE_PRESET_PERMISSIONS`). Note that `role == "admin"` automatically receives `ALL_PERMISSIONS`.
2. Create `app_pages/<module_name>.py` as a direct script (no `st.title`, which is rendered by `app.py`). Start with `render_mode_strip()` and `require_permission(...)`.
3. Register the `st.Page` conditionally in `app.py` inside `st.navigation` with a valid `:material/...:` icon and concise `help=`.
4. Add the new page path to `tests/test_streamlit_ui.py` (`test_first_run_bootstrap_and_all_seven_pages_as_admin`).

### Adding a New Vendor or CLI Operation
1. Add the vendor commands to `VENDOR_COMMANDS` in `net_utils.py` (and `TELNET_DEVICE_TYPE_MAP` if Netmiko supports a `*_telnet` driver).
2. Add the vendor type to `SupportedDeviceType` and `DEVICE_TYPE_LABELS` in `models.py`.
3. Create Jinja2 templates under `templates/<device_type>/` (`vlans.j2`, `port_config.j2`).
4. Add unit tests with mocked `ConnectHandler` in `tests/` and update `Dockerfile` if new top-level `.py` files were added.

## Mandatory Verification Before Completing Changes

Run these commands from the project root before reporting work done:

1. **Automated Unit + Streamlit AppTest Suite (must pass 100%):**
   ```powershell
   .\.venv\Scripts\python.exe -m unittest discover -s tests -v
   ```
2. **Accessibility & Forbidden-Pattern Gate:**
   ```powershell
   .\.venv\Scripts\python.exe -c "import pathlib, re; files = [pathlib.Path('app.py'), pathlib.Path('auth_rbac.py'), *sorted(pathlib.Path('app_pages').glob('*.py'))]; bad = [(f.name, pat) for f in files for pat in ['use_container_width', 'unsafe_allow_html', 'st.html(', 'page_title='] if pat in f.read_text(encoding='utf-8')]; assert not bad, bad; print('OK:', len(files), 'files checked')"
   ```
3. **Production Startup (Windows):**
   ```powershell
   .\start_prod.ps1
   ```
