FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    STREAMLIT_SERVER_HEADLESS=true \
    STREAMLIT_SERVER_ADDRESS=0.0.0.0 \
    STREAMLIT_SERVER_PORT=8501 \
    STREAMLIT_BROWSER_GATHER_USAGE_STATS=false \
    STREAMLIT_CLIENT_SHOW_ERROR_DETAILS=none

WORKDIR /app

# Dependencias del sistema minimas para compilacion de lxml/paramiko/cryptography y healthcheck
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    libxml2 \
    libxslt1.1 \
    && rm -rf /var/lib/apt/lists/*

# Instalar dependencias Python definidas en pyproject.toml (incluye streamlit[auth] / Authlib)
COPY pyproject.toml ./
RUN python -m pip install --upgrade pip && \
    python -m pip install \
      "streamlit[auth]>=1.68.0" \
      "bcrypt>=4.2.0" \
      "pandas>=2.2.0" \
      "pydantic>=2.10.0" \
      "PyYAML>=6.0.0" \
      "Jinja2>=3.1.0" \
      "python-dotenv>=1.0.0" \
      "requests>=2.32.0" \
      "netmiko>=4.4.0" \
      "ncclient>=0.6.15" \
      "ntc-templates>=7.0.0" \
      "textfsm>=1.1.3" \
      "openpyxl>=3.1.5"

# Copiar codigo de la aplicacion
COPY .streamlit/config.toml ./.streamlit/config.toml
COPY app.py auth_rbac.py audit_logger.py compliance_engine.py drivers.py excel_exporter.py models.py net_utils.py notifier.py scheduler_service.py seed_demo.py ui_helpers.py user_store.py ./
COPY 1_backup.py 2_audit.py 3_deploy_vlans.py run_scheduled_backup.py ./
COPY app_pages ./app_pages
COPY templates ./templates
COPY config_vars ./config_vars
COPY inventory.yaml ./inventory.yaml

# Crear usuario no privilegiado y directorios escribibles
RUN useradd --create-home --shell /bin/bash netauto && \
    mkdir -p /app/backups /app/logs /app/reports && \
    chown -R netauto:netauto /app

USER netauto

EXPOSE 8501

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl --fail --silent http://127.0.0.1:8501/_stcore/health || exit 1

CMD ["streamlit", "run", "app.py", "--server.address=0.0.0.0", "--server.port=8501", "--server.headless=true"]
