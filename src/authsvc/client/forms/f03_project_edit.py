# ruff: noqa: RUF001
from authsvc.client.widgets.base import BaseForm


class Form(BaseForm):
    form_id = "F03"
    caption = (
        "Название и описание проекта. Изменение существующего проекта доступно администратору."
    )

    def build(self):
        self.field("id", "Идентификатор", readonly=True)
        self.field("name", "Название")
        self.field("description", "Описание")
        self.save_button = self.action("Сохранить", self.save, write=True)
        self.action("Среды проекта", lambda: self.app.show("F04"))
        self.action("К списку", lambda: self.app.show("F02"))

    def activate(self):
        row = self.app.context.get("project") or {}
        for key in ("id", "name", "description"):
            self.fields[key].set(row.get(key, ""))
        allowed = self.app.session.role == "administrator" or (
            not row and self.app.session.role == "operator"
        )
        self.save_button._permission = allowed
        self.save_button.state(["!disabled"] if allowed else ["disabled"])

    def save(self):
        body = {"name": self.value("name"), "description": self.value("description")}
        path = "/projects/" + self.path_id("id") if self.value("id") else "/projects"
        self.request("PATCH" if self.value("id") else "POST", path, body, done=self.saved)

    def saved(self, row):
        self.app.context["project"] = row
        self.activate()
        self.display(row)
