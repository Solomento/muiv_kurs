# ruff: noqa: RUF001
from tkinter import messagebox

from authsvc.client.presentation import plan_identity
from authsvc.client.widgets.base import BaseForm


class Form(BaseForm):
    form_id = "F08"
    caption = (
        "Создайте план, проверьте сохранённый снимок, затем согласуйте и отправьте его исполнителю."
    )

    def build(self):
        self.field("environment_id", "Среда")
        self.field(
            "operation",
            "Операция",
            "deploy",
            choices=(
                ("deploy", "Развёртывание стенда"),
                ("create", "Создание стенда"),
                ("start", "Запуск стенда"),
                ("stop", "Остановка стенда"),
                ("destroy", "Удаление стенда"),
                ("configure", "Настройка IAM"),
                ("verify", "Проверка готовности"),
            ),
        )
        self.field("plan_id", "Идентификатор плана")
        self.field("state", "Состояние плана", readonly=True)
        self.action("Создать", self.create, write=True)
        self.action("Проверить", self.read)
        self.action("Согласовать", lambda: self.transition("approve"), admin=True)
        self.action("Выполнить", self.apply, write=True)
        self.action("Заменить", lambda: self.transition("supersede"), admin=True)

    def activate(self):
        env = self.app.context.get("environment") or {}
        self.fields["environment_id"].set(self.app.context.get("environment_id", env.get("id", "")))
        plan = self.app.context.get("plan") or {}
        if plan:
            self.fields["plan_id"].set(plan["id"])
            self.fields["state"].set(plan.get("state", ""))

    def create(self):
        self.request(
            "POST",
            "/environments/" + self.path_id("environment_id") + "/plans",
            {"operation": self.value("operation")},
            done=self.loaded,
        )

    def read(self):
        self.request("GET", "/plans/" + self.path_id("plan_id"), done=self.loaded)

    def loaded(self, row):
        plan_id, state = plan_identity(row)
        if "snapshot_sha256" in row:
            self.app.context["plan"] = {
                "id": plan_id,
                "state": state,
                "steps": row.get("snapshot", {}).get("steps", []),
            }
        else:
            self.app.context["plan"] = row
        self.fields["plan_id"].set(plan_id)
        self.fields["state"].set(state)
        self.display(row)

    def transition(self, action):
        self.request(
            "POST", "/plans/" + self.path_id("plan_id") + "/" + action, {}, done=self.loaded
        )

    def apply(self):
        explicit = self.value("operation") == "destroy"
        if explicit and not messagebox.askyesno(
            "Удаление среды",
            "Удалить контейнеры и сеть по согласованному плану? Том данных будет сохранён.",
            parent=self.app.root,
        ):
            return
        self.request(
            "POST",
            "/plans/" + self.path_id("plan_id") + "/apply",
            {"explicit": explicit},
            done=self.submitted,
        )

    def submitted(self, row):
        self.app.context["run"] = row
        self.app.context["environment_id"] = self.value("environment_id")
        self.app.show("F09")
