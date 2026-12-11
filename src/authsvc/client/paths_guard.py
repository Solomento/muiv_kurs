# ruff: noqa: RUF001
"""Canonical file bounds, including Windows junction/reparse-point resolution."""

from __future__ import annotations

from pathlib import Path


class PathGuardError(ValueError):
    pass


def resolve_allowed_path(roots, candidate, *, must_exist=False):
    raw = str(candidate)
    if not raw or any(ord(ch) < 32 for ch in raw) or len(raw) > 32767:
        raise PathGuardError("Недопустимый путь файла.")
    try:
        path = Path(candidate).expanduser().resolve(strict=must_exist)
        allowed = [Path(root).expanduser().resolve(strict=True) for root in roots]
        if not any(root.is_dir() and path.is_relative_to(root) for root in allowed):
            raise PathGuardError("Выбранный путь выходит за разрешённые папки.")
        if must_exist and not path.is_file():
            raise PathGuardError("Выберите обычный файл.")
        if not must_exist and not path.parent.is_dir():
            raise PathGuardError("Папка назначения не существует.")
    except OSError, RuntimeError:
        raise PathGuardError("Не удалось проверить реальный путь файла.") from None
    return path
