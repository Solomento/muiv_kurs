# ruff: noqa: RUF001
from authsvc.client.widgets.base import BaseForm


class Form(BaseForm):
    form_id = "F07"
    caption = "Настройки IAM и запись секретов. Значения секретов не читаются и не отображаются."

    def build(self):
        self.field("environment_id", "Среда")
        self.field("realm", "Область (realm)", "authsvc")
        self.field("client_id", "Идентификатор клиента", "authsvc-public")
        self.field("username", "Рабочий пользователь", "demo")
        self.field("redirect_uri", "Адрес возврата", "http://127.0.0.1:18443/callback")
        self.field(
            "secret_name",
            "Назначение секрета",
            "pg_password",
            choices=(
                ("pg_password", "Пароль PostgreSQL"),
                ("iam_admin_bootstrap", "Начальный пароль администратора Keycloak"),
                ("iam_service_client_secret", "Секрет служебного клиента"),
                ("iam_probe_password", "Пароль проверочного пользователя"),
            ),
        )
        self.field(
            "secret_class",
            "Класс секрета",
            "init_only",
            choices=(("init_only", "Только при создании"), ("runtime", "Во время работы")),
        )
        self.field("secret", "Секрет (только запись)", secret=True)
        self.field("version", "Записанная версия", readonly=True)
        self.fields["secret_name"].trace_add("write", self.secret_class)
        self.secret_class()
        # Reading is RA-09 as well, so the observer gets this button disabled.
        self.action("Прочитать настройки", self.read, write=True)
        self.action("Сохранить настройки", self.save, write=True)
        self.action("Создать план настройки", self.plan, write=True)
        self.action("Записать секрет", self.stage, admin=True)

    def secret_class(self, *_args):
        self.set_choice(
            "secret_class",
            "init_only"
            if self.value("secret_name") in ("pg_password", "iam_admin_bootstrap")
            else "runtime",
        )

    def activate(self):
        env = self.app.context.get("environment") or {}
        if env:
            self.fields["environment_id"].set(env["id"])

    def settings(self):
        return {key: self.value(key) for key in ("realm", "client_id", "username", "redirect_uri")}

    def read(self):
        self.request(
            "GET",
            "/environments/" + self.path_id("environment_id") + "/iam-config",
            done=self.loaded,
        )

    def loaded(self, row):
        for key in ("realm", "client_id", "username", "redirect_uri"):
            if key in row:
                self.fields[key].set(row[key])
        self.display(row)

    def save(self):
        self.request(
            "PUT",
            "/environments/" + self.path_id("environment_id") + "/iam-config",
            self.settings(),
        )

    def plan(self):
        self.app.context["environment_id"] = self.value("environment_id")
        self.app.show("F08")
        self.app.forms["F08"].set_choice("operation", "configure")

    def stage(self):
        secret = self.fields["secret"].get()
        self.fields["secret"].set("")
        self.request(
            "POST",
            "/admin/secrets",
            {
                "environment_id": self.value("environment_id"),
                "name": self.value("secret_name"),
                "class": self.value("secret_class"),
                "value": secret,
            },
            done=self.staged,
        )

    def staged(self, row):
        self.fields["version"].set(row.get("version", ""))
        self.display(row)
