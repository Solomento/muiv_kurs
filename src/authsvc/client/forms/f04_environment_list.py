from authsvc.client.widgets.base import BaseForm


class Form(BaseForm):
    form_id = "F04"
    caption = "Среды выбранного проекта. Готовность и карантин читаются из сохранённых данных."

    def build(self):
        self.field("project_id", "Идентификатор проекта")
        self.action("Обновить", self.refresh)
        self.action("Создать", self.create, admin=True)
        self.action("Открыть", self.open_selected, selected=True)
        self.table(
            (
                ("state", "Состояние"),
                ("quarantined", "Карантин"),
                ("iam_version", "IAM"),
                ("id", "Среда"),
            )
        )

    def activate(self):
        row = self.app.context.get("project") or {}
        if row:
            self.fields["project_id"].set(row["id"])

    def refresh(self):
        self.request(
            "GET", "/projects/" + self.path_id("project_id") + "/environments", done=self.show_rows
        )

    def create(self):
        self.app.context["environment"] = None
        self.app.context["project_id"] = self.value("project_id")
        self.app.show("F05")

    def open_selected(self):
        row = self.selected()
        if row:
            self.app.context["environment"] = row
            self.app.show("F05")
        else:
            super().open_selected()
