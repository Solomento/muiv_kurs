#!/usr/bin/env bash
# Запуск сервера одной командой (Linux): bash start_server.sh
# При первом запуске создаётся окружение Python 3.14 с зависимостями из deps/requirements-server.lock
# и инициализируется установка: вводятся пароль системного хранилища и реквизиты первого администратора.
# При следующих запусках вводится только пароль системного хранилища.
set -euo pipefail

CODE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUNTIME_ROOT="${AUTHSVC_RUNTIME_ROOT:-$HOME/.local/share/authsvc}"
VENV_DIR="${AUTHSVC_VENV:-$HOME/.local/share/authsvc-venv}"

if ! command -v python3.14 >/dev/null 2>&1; then
    echo "Не найден python3.14: установите Python 3.14 для Linux." >&2
    exit 1
fi

if [ ! -x "$VENV_DIR/bin/python" ]; then
    echo "Первый запуск: создаётся окружение $VENV_DIR"
    python3.14 -m venv "$VENV_DIR"
    "$VENV_DIR/bin/python" -m pip install --quiet -r "$CODE_DIR/deps/requirements-server.lock"
fi

if ! "$VENV_DIR/bin/python" - <<'PY'
import socket
with socket.socket() as sock:
    try:
        sock.bind(("127.0.0.1", 8765))
    except OSError:
        raise SystemExit(1)
PY
then
    echo "Порт 127.0.0.1:8765 занят другой программой. Освободите его и повторите запуск." >&2
    exit 1
fi

ARGS=(--runtime-root "$RUNTIME_ROOT" --docker-config "$RUNTIME_ROOT/docker-config")
if [ ! -f "$RUNTIME_ROOT/server.json" ]; then
    ARGS+=(--initialize-admin)
fi

cd "$CODE_DIR"
export PYTHONPATH="$CODE_DIR/src${PYTHONPATH:+:$PYTHONPATH}"
exec "$VENV_DIR/bin/python" -m authsvc.launcher.supervisor "${ARGS[@]}"
