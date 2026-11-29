#!/usr/bin/env bash
# Double-click launcher for macOS (also works on Linux: `bash start.command`).
# First run: creates a private Python environment in .venv and installs this app's Python packages
# (needs internet, a few minutes). Later runs start immediately. Installs no system tools.
set -uo pipefail
cd "$(dirname "$0")" || exit 1

pause() { echo; read -r -p "按 Enter 關閉視窗 / Press Enter to close… " _ || true; }

find_python() {
    for c in python3.13 python3.12 python3.11 python3 python; do
        if command -v "$c" >/dev/null 2>&1 &&
           "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
            echo "$c"
            return 0
        fi
    done
    return 1
}

if ! .venv/bin/python -c "import bt_analyzer.gui.main" >/dev/null 2>&1; then
    PY="$(find_python)" || {
        echo "找不到 Python 3.11 以上版本。請到 https://www.python.org/downloads/ 下載安裝後再試一次。"
        echo "Python 3.11 or newer was not found. Install it from https://www.python.org/downloads/ and try again."
        pause
        exit 1
    }
    echo "第一次啟動：正在安裝需要的套件（需要網路，約 2–5 分鐘）…"
    echo "First start: installing the required packages (needs internet, about 2-5 minutes)…"
    "$PY" -m venv .venv &&
        .venv/bin/python -m pip install --upgrade pip &&
        .venv/bin/python -m pip install -e ".[gui,ble]" || {
        echo
        echo "安裝失敗，請確認網路連線後再試一次。若仍失敗，請把上面的訊息截圖回報。"
        echo "Installation failed. Check the internet connection and try again."
        pause
        exit 1
    }
fi

echo "正在開啟藍牙 RX 封包分析器… / Starting the analyzer…"
.venv/bin/python -m bt_analyzer gui "$@"
status=$?
if [ "$status" -ne 0 ]; then
    echo "程式異常結束（代碼 $status）。 / The app exited with code $status."
    pause
fi
exit "$status"
