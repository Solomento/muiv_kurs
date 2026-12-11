# ruff: noqa: RUF001
import os
import tempfile
from tkinter import filedialog

from authsvc.client.paths_guard import PathGuardError, resolve_allowed_path
from authsvc.client.widgets.base import BaseForm


class Form(BaseForm):
    form_id = "F11"
    caption = (
        "Отчёт строится сервисом только по сохранённым данным. Выберите "
        "файл через системный диалог."
    )

    def build(self):
        self.field("project_id", "Проект (необязательно)")
        self.field("environment_id", "Среда (необязательно)")
        self.field("format", "Формат", "docx", choices=(("docx", "DOCX"), ("xlsx", "XLSX")))
        self.action("Сохранить отчёт", self.export)

    def activate(self):
        project = self.app.context.get("project") or {}
        env = self.app.context.get("environment") or {}
        if project:
            self.fields["project_id"].set(project["id"])
        if env:
            self.fields["environment_id"].set(env["id"])

    def export(self):
        extension = self.value("format")
        selected = filedialog.asksaveasfilename(
            parent=self.app.root,
            title="Сохранить отчёт",
            initialdir=str(self.app.allowed_roots[0]),
            initialfile="Отчёт." + extension,
            defaultextension="." + extension,
            filetypes=[(extension.upper(), "*." + extension)],
        )
        if not selected:
            return
        try:
            path = resolve_allowed_path(self.app.allowed_roots, selected)
        except PathGuardError as exc:
            self.notice.set(str(exc))
            return
        body = {
            "format": extension,
            **{key: self.value(key) for key in ("project_id", "environment_id") if self.value(key)},
        }
        self.request("POST", "/exports", body, binary=True, done=lambda raw: self.saved(path, raw))

    def saved(self, path, raw):
        if not raw.startswith(b"PK"):
            self.notice.set("Сервис не вернул корректный офисный файл.")
            return
        try:
            path = resolve_allowed_path(self.app.allowed_roots, path)
            with tempfile.NamedTemporaryFile(
                dir=path.parent, prefix=".authsvc-", delete=False
            ) as handle:
                temporary = handle.name
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        except OSError:
            self.notice.set("Не удалось сохранить отчёт в выбранную папку.")
            return
        self.notice.set("Отчёт сохранён: " + str(path))
