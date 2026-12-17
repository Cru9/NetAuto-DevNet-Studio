@echo off
chcp 65001 >nul
setlocal EnableExtensions

title NetAuto DevNet Studio - Produccion
cd /d "%~dp0"

set "PYTHON_EXE=%~dp0.venv\Scripts\python.exe"
if not exist "%PYTHON_EXE%" (
    echo [ERROR] No se encontro el entorno virtual en:
    echo   %PYTHON_EXE%
    echo Verifica que la carpeta .venv exista junto a este archivo .bat.
    pause
    exit /b 1
)

set "NETAUTO_AUTH_MODE=auto"
set "STREAMLIT_BROWSER_GATHER_USAGE_STATS=false"
set "STREAMLIT_CLIENT_SHOW_ERROR_DETAILS=none"

echo ==============================================================
echo   NetAuto DevNet Studio (Produccion)
echo   URL local: http://127.0.0.1:8501
echo   Presiona Ctrl+C en esta ventana para detener el servidor.
echo ==============================================================
echo.

netstat -ano | findstr ":8501 " | findstr "LISTENING" >nul 2>&1
if not errorlevel 1 (
    echo [INFO] El servidor ya esta ejecutandose en http://127.0.0.1:8501
    echo Abriendo en tu navegador...
    start "" "http://127.0.0.1:8501"
    pause
    exit /b 0
)

if not exist ".env" if not exist ".streamlit\secrets.toml" (
    echo [AVISO] No se detecto .env ni .streamlit\secrets.toml.
    echo Puedes ingresar credenciales por sesion o copiar .env.example / .streamlit\secrets.toml.example.
    echo.
)

echo Iniciando servidor Streamlit, espera unos segundos...
echo.

"%PYTHON_EXE%" -u -m streamlit run app.py --server.address 127.0.0.1 --server.port 8501 --client.showErrorDetails none --browser.gatherUsageStats false %*

if errorlevel 1 (
    echo.
    echo [ERROR] El servidor finalizo con un codigo de error (%ERRORLEVEL%).
    pause
)

endlocal
