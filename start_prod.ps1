<#
.SYNOPSIS
Inicia NetAuto DevNet Studio en modo Produccion endurecido en Windows PowerShell.
#>
param(
    [string]$BindAddress = "127.0.0.1",
    [int]$Port = 8501
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

$PythonExe = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    Write-Error "No se encontro el entorno virtual en $PythonExe"
    exit 1
}

$env:NETAUTO_AUTH_MODE = "auto"
$env:STREAMLIT_BROWSER_GATHER_USAGE_STATS = "false"
$env:STREAMLIT_CLIENT_SHOW_ERROR_DETAILS = "none"
$env:STREAMLIT_SERVER_HEADLESS = "true"

Write-Host "Iniciando NetAuto DevNet Studio (Produccion) en http://${BindAddress}:${Port} ..." -ForegroundColor Cyan
if (-not (Test-Path ".env") -and -not (Test-Path ".streamlit\secrets.toml")) {
    Write-Warning "No se detecto .env ni .streamlit\secrets.toml. Copia .env.example o .streamlit\secrets.toml.example para credenciales permanentes de tus equipos."
}

& $PythonExe -m streamlit run app.py `
    --server.address $BindAddress `
    --server.port $Port `
    --server.headless true `
    --client.showErrorDetails none `
    --browser.gatherUsageStats false
