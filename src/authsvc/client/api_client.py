# ruff: noqa: RUF001
"""Bound loopback HTTP transport. No cookies, local database or execution core."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

from authsvc.client.session_store import SessionStore


class ClientError(Exception):
    def __init__(self, message, status=0):
        super().__init__(message)
        self.status = status


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


class APIClient:
    def __init__(self, base_url="http://127.0.0.1:8765", session=None, timeout_s=20):
        parsed = urllib.parse.urlsplit(base_url)
        try:
            port = parsed.port
        except ValueError:
            raise ClientError("Некорректный порт сервиса.") from None
        if (
            parsed.scheme != "http"
            or parsed.hostname not in ("127.0.0.1", "localhost")
            or not port
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
            or parsed.username
            or parsed.password
        ):
            raise ClientError("Допускается только локальный HTTP-сервис с явно заданным портом.")
        self.base_url = base_url.rstrip("/")
        self.session = session or SessionStore()
        self.timeout_s = timeout_s
        self.opener = urllib.request.build_opener(_NoRedirect(), urllib.request.ProxyHandler({}))

    def request(self, method, path, body=None, *, binary=False, token=None):
        if not path.startswith("/") or path.startswith("//") or "\\" in path:
            raise ClientError("Недопустимый адрес операции.")
        payload = None
        headers = {"Accept": "application/json"}
        if body is not None:
            payload = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
            if len(payload) > 256 * 1024:
                raise ClientError("Документ превышает 256 КиБ.")
            headers["Content-Type"] = "application/json"
        if token is None:
            # None means the current session; an empty string sends no token at all.
            token = self.session.token
        if token:
            headers["Authorization"] = "Bearer " + token
        request = urllib.request.Request(
            self.base_url + "/api/v1" + path, data=payload, headers=headers, method=method
        )
        try:
            response = self.opener.open(request, timeout=self.timeout_s)
        except urllib.error.HTTPError as exc:
            status = exc.code
            exc.close()
            if status == 401:
                # Only the session that sent this request ends; a newer login stays.
                self.session.clear_if(token)
                raise ClientError("Сессия завершена. Войдите снова.", 401) from None
            messages = {
                400: "Проверьте поля запроса.",
                403: "Недостаточно прав для этой операции.",
                404: "Запись или операция не найдена.",
                409: "Состояние изменилось. Обновите данные.",
                413: "Документ превышает ограничение сервиса.",
                415: "Сервис ожидает JSON-документ.",
                429: "Слишком много запросов. Повторите позднее.",
            }
            raise ClientError(
                messages.get(status, "Сервис не выполнил операцию."), status
            ) from None
        except OSError, ValueError:
            raise ClientError("Нет соединения с локальным сервисом.") from None
        with response:
            raw = response.read(16 * 1024 * 1024 + 1)
            if len(raw) > 16 * 1024 * 1024:
                raise ClientError("Ответ превышает допустимый размер.")
        if binary:
            return raw
        if not raw:
            return None
        try:
            return json.loads(raw)
        except ValueError, UnicodeError:
            raise ClientError("Сервис вернул некорректный ответ.") from None

    def authenticate(self, username, password):
        """Sign in without installing the session; the caller installs it later."""
        # The sign-in carries no session token, so a refused attempt clears no session.
        return self.request(
            "POST", "/auth/login", {"username": username, "password": password}, token=""
        )

    def login(self, username, password):
        result = self.authenticate(username, password)
        self.session.set(result["token"], result["expires_at"], result["user"])
        return result

    def logout(self, token=None):
        """End the session of ``token``; by default the current one."""
        if token is None:
            token = self.session.token
        if not token:
            return None
        try:
            return self.request("DELETE", "/auth/session", token=token)
        finally:
            # A login made while this request was under way keeps its session.
            self.session.clear_if(token)
