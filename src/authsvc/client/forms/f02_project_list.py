from authsvc.client.widgets.base import BaseForm


class Form(BaseForm):
    form_id = "F02"
    caption = "Проекты, доступные вашей учётной записи. Выбор строки открывает карточку."

    def build(self):
        self.field("search", "Поиск по названию")
        self.action("Обновить", self.refresh)
        self.action("Создать", self.create, admin=True)
        self.action("Открыть", self.open_selected, selected=True)
        self.table((("name", "Название"), ("description", "Описание"), ("id", "Идентификатор")))

    def refresh(self):
        text = self.value("search").casefold()
        self.request(
            "GET",
            "/projects",
            done=lambda rows: self.show_rows(
                [row for row in rows if not text or text in row.get("name", "").casefold()]
            ),
        )

    def create(self):
        self.app.context["project"] = None
        self.app.show("F03")

    def open_selected(self):
        row = self.selected()
        if row:
            self.app.context["project"] = row
            self.app.show("F03")
        else:
            super().open_selected()
