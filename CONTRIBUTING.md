# Guía de Contribución — NetAuto DevNet Studio

¡Gracias por tu interés en contribuir a **NetAuto DevNet Studio**!

## Estándares de desarrollo
- **Validación estricta:** toda entrada de red (equipos, VLANs, puertos, RESTCONF) debe validarse con Pydantic v2 en `models.py`.
- **Seguridad primero:** nunca agregues contraseñas hardcodeadas, `verify=False` forzado ni saltos de permisos RBAC. Toda nueva página en `app_pages/` debe llamar a `render_mode_strip()` y `require_permission(...)`.
- **Streamlit 1.68:** usa APIs nativas (`width="stretch"`, íconos `:material/...:`, `alt=` descriptivo en tablas/gráficos, sin CSS hackeado ni `use_container_width`).
- **Pruebas:** toda nueva funcionalidad o driver debe incluir pruebas unitarias (con mocks en `tests/`) y pasar `AppTest`.

## Flujo recomendado
1. Haz un *fork* del repositorio y crea una rama descriptiva (`feat/soporte-aruba`, `fix/parser-huawei`).
2. Ejecuta la suite completa de pruebas antes de abrir el Pull Request:
   ```bash
   python -m unittest discover -s tests -v
   ```
3. Abre un Pull Request describiendo el problema, los cambios realizados y la evidencia de pruebas.
