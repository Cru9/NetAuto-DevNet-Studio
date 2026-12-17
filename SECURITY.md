# Política de Seguridad — NetAuto DevNet Studio

## Separación Producción vs. Modo Demo
- **Modo Producción (por defecto):** no existen cuentas ni contraseñas predefinidas. En el primer arranque, el sistema obliga a crear un Administrador con política de contraseña fuerte (mínimo 10 caracteres, mayúscula, minúscula, dígito y símbolo) almacenada con `bcrypt` (cost 12).
- **Modo Demo (`NETAUTO_DEMO_MODE=true`):** diseñado únicamente para evaluación local, portafolio o ejercicios de laboratorio. **Nunca actives `NETAUTO_DEMO_MODE=true` en un servidor expuesto o conectado a una red de producción.**

## Buenas prácticas obligatorias en producción
1. **Nunca subas a Git** `.env`, `.streamlit/secrets.toml`, `logs/`, `backups/` ni `reports/` (ya excluidos en `.gitignore` y `.dockerignore`).
2. **Usa HTTPS siempre:** despliega detrás del proxy **Caddy** (`docker-compose.yml`) o Nginx con TLS válido.
3. **Prefiere SSH sobre Telnet:** el soporte Telnet es exclusivamente para switches legados en VLANs de gestión aisladas.
4. **Activa OIDC SSO** (`NETAUTO_REQUIRE_OIDC=true`) cuando dispongas de Microsoft Entra ID, Google Workspace, Okta o Keycloak.

## Reporte de vulnerabilidades
Si encuentras un problema de seguridad, por favor **no** abras un Issue público con detalles explotables; repórtalo de forma privada al mantenedor del repositorio para su corrección coordinada.
