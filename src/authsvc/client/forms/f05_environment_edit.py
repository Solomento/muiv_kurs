# ruff: noqa: RUF001
from authsvc.client.widgets.base import BaseForm

_IAM = "sha256:27b3230fbabb8c9ff3c66c864cf09dcd8a41aca82e5100679d109ef0eeb05741"
_PG = "sha256:bd5dfa494a5a259704365813dbfa5fa6b3e69be7348d43b547f540c730478583"


class Form(BaseForm):
    form_id = "F05"
    caption = (
        "Образы закреплены по дайджестам. Все опубликованные порты доступны только через 127.0.0.1."
    )

    def build(self):
        for key, label, default, readonly in (
            ("id", "Идентификатор среды", "", True),
            ("project_id", "Проект", "", False),
            ("iam_version", "Версия IAM", "26.8.0", False),
            ("iam_digest", "Digest IAM", _IAM, False),
            ("pg_major", "Версия PostgreSQL", "18", False),
            ("pg_digest", "Digest PostgreSQL", _PG, False),
            ("http_port", "HTTP-порт", "18080", False),
            ("pg_port", "Порт PostgreSQL", "15432", False),
            ("management_port", "Порт управления (вычисляется)", "18081", True),
        ):
            self.field(key, label, default, readonly=readonly)
        self.fields["http_port"].trace_add("write", self.management)
        self.save_button = self.action("Сохранить", self.save, write=True)
        self.action("Сверить состояние", self.reconcile, write=True)
        self.action("Импорт JSON", self.import_json, write=True)
        self.action("Настройка IAM", lambda: self.app.show("F07"))

    def management(self, *_args):
        try:
            self.fields["management_port"].set(str(int(self.value("http_port")) + 1))
        except ValueError:
            self.fields["management_port"].set("Проверьте HTTP-порт")

    def activate(self):
        row = self.app.context.get("environment") or {}
        project = self.app.context.get("project") or {}
        self.fields["id"].set(row.get("id", ""))
        self.fields["project_id"].set(
            row.get("project_id", self.app.context.get("project_id", project.get("id", "")))
        )
        allowed = self.app.session.role == "administrator" or (
            self.app.session.role == "operator" and bool(row.get("id"))
        )
        self.save_button._permission = allowed
        self.save_button.state(["!disabled"] if allowed else ["disabled"])
        for key in ("iam_version", "iam_digest", "pg_major", "pg_digest"):
            if key in row:
                self.fields[key].set(row[key])
        for key, slot in (("http_port", "keycloak_http"), ("pg_port", "postgres")):
            port = row.get("ports", {}).get(slot)
            if port is not None:
                self.fields[key].set(port.get("port") if isinstance(port, dict) else port)

    def save(self):
        row = self.app.context.get("environment") or {}
        existing = bool(self.value("id")) and row.get("id") == self.value("id")
        try:
            body = {key: self.value(key) for key in ("iam_version", "iam_digest", "pg_digest")}
            body["pg_major"] = self.integer("pg_major")
            # The form edits two ports only: the other published ports and the
            # container variables of a saved environment, imported from JSON for
            # example, are kept as they are.
            body["ports"] = {
                **(row.get("ports", {}) if existing else {}),
                "keycloak_http": self.integer("http_port"),
                "postgres": self.integer("pg_port"),
            }
            if existing:
                # The service refuses the save when the settings shown here changed
                # meanwhile, for example by an import whose answer did not arrive.
                body["expected"] = {
                    key: row[key] for key in ("ports", "container_env") if key in row
                }
            if not self.value("id"):
                body["container_env"] = {}
        except ValueError:
            self.notice.set("Версия PostgreSQL и порты должны быть целыми числами.")
            return
        path = (
            "/environments/" + self.path_id("id")
            if self.value("id")
            else "/projects/" + self.path_id("project_id") + "/environments"
        )
        self.request("PATCH" if self.value("id") else "POST", path, body, done=self.saved)

    def saved(self, row):
        self.app.context["environment"] = row
        self.activate()
        self.display(row)

    def reconcile(self):
        self.request("POST", "/environments/" + self.path_id("id") + "/reconcile", {})

    def import_json(self):
        from authsvc.client.dialogs.import_dialog import ImportDialog

        # The window belongs to the session: logout and a new login close it.
        self.app.dialogs.append(ImportDialog(self.app, self.value("id")))
