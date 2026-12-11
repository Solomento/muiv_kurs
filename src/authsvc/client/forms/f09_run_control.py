from tkinter import messagebox
from urllib.parse import quote
from uuid import UUID

from authsvc.client.widgets.base import BaseForm


def _same_id(returned, typed):
    # The service accepts any UUID spelling and answers with the canonical one.
    try:
        return UUID(str(returned)) == UUID(typed)
    except ValueError:
        return False


class Form(BaseForm):
    form_id = "F09"
    caption = (
        "Состояния шагов сохраняются сервисом. Отмена не отменяет уже "
        "выполненные внешние изменения."
    )

    def build(self):
        self.field("run_id", "Запуск")
        self.field("environment_id", "Среда")
        self.field("plan_id", "План")
        self.field("state", "Состояние / итог", readonly=True)
        self.field("generation", "Поколение аренды", readonly=True)
        self.action("Обновить", self.refresh)
        self.action("Отменить", self.cancel, write=True)
        self.action("Продолжить", self.resume, write=True)
        self.action("Сверить среду", self.reconcile, write=True)
        self.table(
            (
                ("seq", "Шаг"),
                ("adapter_action", "Действие"),
                ("state", "Состояние"),
                ("finished_at", "Завершён"),
            )
        )

    def activate(self):
        run = self.app.context.get("run") or {}
        env = self.app.context.get("environment") or {}
        for key, slot in (("run_id", "id"), ("plan_id", "plan_id")):
            if slot in run:
                self.fields[key].set(run[slot])
        self.fields["environment_id"].set(
            run.get("environment_id", self.app.context.get("environment_id", env.get("id", "")))
        )

    def refresh(self):
        self.request("GET", "/runs/" + self.path_id("run_id"), done=self.loaded)

    def loaded(self, payload):
        run = payload.get("run", payload)
        self.app.context["run"] = run
        self.fields["state"].set(run.get("outcome") or run.get("state", ""))
        self.fields["generation"].set(run.get("fencing_generation", ""))
        self.fields["plan_id"].set(run.get("plan_id", ""))
        self.show_rows(payload.get("steps", []))

    def cancel(self):
        self.request(
            "POST",
            "/runs/" + self.path_id("run_id") + "/cancel",
            {},
            done=lambda _value: self.refresh(),
        )

    def resume(self):
        # The stored plan shows whether the tail removes the stand; as in F08, the
        # removal is confirmed by the user before the confirmation flag is sent.
        # Plan and run are taken at the click, so the answer and the request refer
        # to the plan that was read even if the fields are edited meanwhile.
        plan_id, run_id = self.value("plan_id"), self.value("run_id")
        self.request(
            "GET",
            "/plans/" + quote(plan_id, safe=""),
            done=lambda plan: self.resume_plan(plan, plan_id, run_id),
        )

    def resume_plan(self, plan, plan_id, run_id):
        if not _same_id(plan.get("id"), plan_id) or (
            self.value("plan_id"),
            self.value("run_id"),
        ) != (plan_id, run_id):
            self.notice.set(
                "План или запуск изменились, пока читался план. Нажмите «Продолжить» ещё раз."
            )
            return
        explicit = any(
            step.get("adapter_action") == "stand.destroy" for step in plan.get("steps", [])
        )
        if explicit and not messagebox.askyesno(
            "Удаление среды",
            "Продолжить удаление контейнеров и сети по согласованному плану? "
            "Том данных будет сохранён.",
            parent=self.app.root,
        ):
            return
        self.request(
            "POST",
            "/plans/" + quote(plan_id, safe="") + "/apply",
            {"resume_of_run_id": run_id, "explicit": explicit},
            done=self.submitted,
        )

    def submitted(self, row):
        self.app.context["run"] = row
        self.activate()
        self.refresh()

    def reconcile(self):
        self.request(
            "POST",
            "/environments/" + self.path_id("environment_id") + "/reconcile",
            {},
            done=self.display,
        )
