## Resumen del cambio
Explica brevemente qué agrega o corrige este Pull Request.

## Lista de verificación
- [ ] Las entradas de usuario están validadas con Pydantic (`models.py`).
- [ ] Se respetan los permisos granulares RBAC (`require_permission`).
- [ ] Todas las tablas y gráficos nuevos incluyen `alt=` descriptivo.
- [ ] No se incluyeron secretos (`.env`, `secrets.toml`, `logs/`, `backups/`).
- [ ] `python -m unittest discover -s tests -v` pasa al 100%.
