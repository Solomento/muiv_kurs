from authsvc.client.widgets.base import BaseForm


class Form(BaseForm):
    form_id = "F13"
    caption = "Текущая сессия и назначения. Токен хранится только в памяти этого приложения."

    def build(self):
        self.field("username", "Пользователь", readonly=True)
        self.field("role", "Роль", readonly=True)
        self.field("expires", "Срок сессии", readonly=True)
        self.action("Обновить", self.refresh)
        self.action("Завершить сессию", self.app.logout)

    def activate(self):
        self.fields["username"].set(self.app.session.principal.get("username", ""))
        self.fields["role"].set(
            {"administrator": "Администратор", "operator": "Оператор", "observer": "Наблюдатель"}[
                self.app.session.role
            ]
        )
        self.fields["expires"].set(self.app.session.expires_at or "")
        self.display(self.app.session.principal)

    def refresh(self):
        self.request("GET", "/me", done=self.loaded)

    def loaded(self, row):
        self.app.session.set_principal(row)
        self.activate()
        self.app.rebuild_navigation()
