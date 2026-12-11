from urllib.parse import urlencode

from authsvc.client.widgets.base import BaseForm


class Form(BaseForm):
    form_id = "F10"
    caption = "Журнал доступных проектов. Записи отражают сохранённые действия и результаты."

    def build(self):
        self.field("project_id", "Проект (необязательно)")
        self.field("environment_id", "Среда (необязательно)")
        self.field("limit", "Количество записей", "100")
        self.action("Показать", self.refresh)
        self.table(
            (
                ("occurred_at", "Время"),
                ("action_code", "Действие"),
                ("outcome", "Результат"),
                ("target_id", "Объект"),
            )
        )

    def activate(self):
        project = self.app.context.get("project") or {}
        env = self.app.context.get("environment") or {}
        if project:
            self.fields["project_id"].set(project["id"])
        if env:
            self.fields["environment_id"].set(env["id"])

    def refresh(self):
        query = {
            key: self.value(key)
            for key in ("project_id", "environment_id", "limit")
            if self.value(key)
        }
        self.request("GET", "/audit?" + urlencode(query), done=self.show_rows)
