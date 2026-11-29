@echo off
rem Double-click launcher for Windows.
rem First run: creates a private Python environment in .venv and installs this app's Python packages
rem (needs internet, a few minutes). Later runs start immediately. Installs no system tools.
chcp 65001 >nul
cd /d "%~dp0"

".venv\Scripts\python.exe" -c "import bt_analyzer.gui.main" >nul 2>&1
if not errorlevel 1 goto run

set "PY="
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
if not errorlevel 1 set "PY=py -3"
if not defined PY (
    python -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)" >nul 2>&1
    if not errorlevel 1 set "PY=python"
)
if not defined PY (
    echo 找不到 Python 3.11 以上版本。請到 https://www.python.org/downloads/ 下載安裝，
    echo 安裝時記得勾選「Add python.exe to PATH」，然後再試一次。
    echo Python 3.11 or newer was not found. Install it from https://www.python.org/downloads/
    echo and tick "Add python.exe to PATH" during installation.
    pause
    exit /b 1
)

echo 第一次啟動：正在安裝需要的套件（需要網路，約 2-5 分鐘）...
echo First start: installing the required packages (needs internet, about 2-5 minutes)...
%PY% -m venv .venv || goto fail
".venv\Scripts\python.exe" -m pip install --upgrade pip || goto fail
".venv\Scripts\python.exe" -m pip install -e ".[gui,ble]" || goto fail

:run
echo 正在開啟藍牙 RX 封包分析器... / Starting the analyzer...
".venv\Scripts\python.exe" -m bt_analyzer gui %*
if errorlevel 1 (
    echo 程式異常結束。 / The app exited with an error.
    pause
)
exit /b

:fail
echo.
echo 安裝失敗，請確認網路連線後再試一次。若仍失敗，請把上面的訊息截圖回報。
echo Installation failed. Check the internet connection and try again.
pause
exit /b 1
