# ruff: noqa: RUF001
from pathlib import Path
from tkinter import filedialog

from authsvc.client.api_client import ClientError
from authsvc.client.widgets.base import BaseForm


class Form(BaseForm):
    form_id = "F06"
    caption = (
        "Соединение с локальным сервисом и папки для выбранных файлов. "
        "Токен не сохраняется на диск."
    )

    def build(self):
        self.field("server", "Адрес сервиса", self.app.api.base_url, readonly=True)
        self.field("expires", "Сессия действует до", readonly=True)
        self.field("roots", "Разрешённые папки", readonly=True)
        self.action("Проверить соединение", self.check)
        self.action("Добавить папку", self.add_root)
        self.action("Личный кабинет", lambda: self.app.show("F13"))

    def activate(self):
        self.fields["expires"].set(self.app.session.expires_at or "Вход не выполнен")
        self.fields["roots"].set("; ".join(str(root) for root in self.app.allowed_roots))

    def check(self):
        # A 401 without a session only means that sign-in is required. A 401 of an
        # ended session takes the common path, which closes the session's windows.
        token = self.app.session.token

        def request():
            try:
                self.app.api.request("GET", "/help", token=token or "")
            except ClientError as exc:
                if exc.status == 401 and not token:
                    return {"соединение": "Сервис доступен. Требуется вход."}
                raise
            return {"соединение": "Сервис доступен."}

        self.app.background(self, request, self.display)

    def add_root(self):
        path = filedialog.askdirectory(
            parent=self.app.root, title="Разрешить папку для импорта и экспорта", mustexist=True
        )
        if path:
            root = Path(path).resolve(strict=True)
            if root not in self.app.allowed_roots:
                self.app.allowed_roots.append(root)
            self.activate()
            self.notice.set("Папка разрешена для текущего сеанса приложения.")
