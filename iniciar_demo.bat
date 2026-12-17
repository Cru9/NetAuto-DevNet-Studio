@echo off
chcp 65001 >nul
setlocal EnableExtensions

title NetAuto DevNet Studio - Modo Demo / Laboratorio GitHub
cd /d "%~dp0"

set "PYTHON_EXE=%~dp0.venv\Scripts\python.exe"
if not exist "%PYTHON_EXE%" (
    echo [ERROR] No se encontro el entorno virtual en: %PYTHON_EXE%
    pause
    exit /b 1
)

set "NETAUTO_DEMO_MODE=true"
set "NETAUTO_AUTH_MODE=auto"
set "STREAMLIT_BROWSER_GATHER_USAGE_STATS=false"

echo ==============================================================
echo   NetAuto DevNet Studio - MODO DEMO / PRACTICA DEVNET
echo   URL local: http://127.0.0.1:8501
echo   Admin Demo:    admin    / DevNet#Demo2026
echo   Operador Demo: operador / DevNet#Oper2026
echo   Auditor Demo:  auditor  / DevNet#View2026
echo ==============================================================
echo.

"%PYTHON_EXE%" seed_demo.py
echo.
echo Iniciando servidor Streamlit...
"%PYTHON_EXE%" -u -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501 --browser.gatherUsageStats false %*

if errorlevel 1 pause
endlocal
