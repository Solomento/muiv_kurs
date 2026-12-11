from authsvc.client.widgets.base import BaseForm


class Form(BaseForm):
    form_id = "F01"
    caption = "Войдите в локальный сервис управления развёртыванием."

    def build(self):
        self.field("username", "Имя пользователя")
        self.field("password", "Пароль", secret=True)
        self.action("Войти", self.submit)
        self.action("Соединение", lambda: self.app.show("F06"))
        self.notice.set("Пароль передаётся только сервису и очищается после отправки.")
        self.editor.bind("<Return>", lambda _event: self.submit())

    def submit(self):
        password = self.fields["password"].get()
        self.fields["password"].set("")
        self.app.login(self.value("username"), password, source=self)
