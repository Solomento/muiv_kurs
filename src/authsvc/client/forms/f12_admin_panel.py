# ruff: noqa: RUF001
from authsvc.client.widgets.base import BaseForm


class Form(BaseForm):
    form_id = "F12"
    caption = "Пользователи, роли и назначения. Полномочия каждого запроса проверяет сервис."

    def build(self):
        self.field("username", "Новый пользователь")
        self.field("password", "Пароль (только запись)", secret=True)
        self.field("user_id", "Пользователь для назначения / блокировки")
        self.field(
            "role_code",
            "Роль",
            "observer",
            choices=(
                ("administrator", "Администратор"),
                ("operator", "Оператор"),
                ("observer", "Наблюдатель"),
            ),
        )
        self.field(
            "scope_type",
            "Область",
            "project",
            choices=(
                ("all", "Все проекты и среды"),
                ("project", "Проект"),
                ("environment", "Среда"),
            ),
        )
        self.field("project_id", "Проект")
        self.field("environment_id", "Среда / снятие карантина")
        self.field("assignment_id", "Назначение для отзыва")
        for label, command in (
            ("Пользователи", self.users),
            ("Создать", self.create),
            ("Назначить роль", self.assign),
            ("Блокировать", self.disable),
            ("Отозвать", self.revoke),
            ("Очередь", self.queue),
            ("Снять карантин", self.release),
        ):
            self.action(label, command, admin=True)
        self.table(
            (("username", "Пользователь"), ("is_disabled", "Заблокирован"), ("id", "Идентификатор"))
        )

    def users(self):
        self.request("GET", "/admin/users", done=self.show_rows)

    def _selection(self, event=None):
        super()._selection(event)
        row = self.selected()
        if row:
            self.fields["user_id"].set(row["id"])

    def create(self):
        password = self.fields["password"].get()
        self.fields["password"].set("")
        self.request(
            "POST",
            "/admin/users",
            {"username": self.value("username"), "password": password},
            done=lambda _row: self.users(),
        )

    def assign(self):
        body = {key: self.value(key) for key in ("user_id", "role_code", "scope_type")}
        for key in ("project_id", "environment_id"):
            if self.value(key):
                body[key] = self.value(key)
        self.request("POST", "/admin/assignments", body, done=self.display)

    def disable(self):
        self.request(
            "DELETE",
            "/admin/users",
            {"user_id": self.value("user_id")},
            done=lambda _row: self.users(),
        )

    def revoke(self):
        self.request(
            "DELETE",
            "/admin/assignments",
            {"user_id": self.value("user_id"), "assignment_id": self.value("assignment_id")},
            done=self.display,
        )

    def queue(self):
        self.request("GET", "/admin/approvals-queue", done=self.display)

    def release(self):
        self.request(
            "POST",
            "/environments/" + self.path_id("environment_id") + "/quarantine:release",
            {},
            done=self.display,
        )
