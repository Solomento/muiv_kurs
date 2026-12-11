# ruff: noqa: RUF001
"""Native Tkinter client. Every product action crosses the authenticated HTTP API."""

from __future__ import annotations

import importlib
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import ttk

from authsvc.client.api_client import APIClient, ClientError
from authsvc.client.menu import FORM_DEFINITIONS, menu_groups

_PALETTE = {
    "nav": "#172C32",
    "active": "#28505A",
    "background": "#EEF2F1",
    "surface": "#FFFFFF",
    "ink": "#18343B",
    "muted": "#5C7379",
    "accent": "#167D69",
    "border": "#D4DEDB",
}


class ClientApp:
    def __init__(self, root=None, *, base_url="http://127.0.0.1:8765", api=None):
        self.root = root or tk.Tk()
        self.api = api or APIClient(base_url)
        self.session = self.api.session
        self.root.title("Управление единой аутентификацией")
        self.root.geometry("1280x840")
        self.root.minsize(1180, 760)
        self.root.configure(background=_PALETTE["background"])
        self.context = {}
        self.forms = {}
        self.dialogs = []
        self.current_form = None
        self.allowed_roots = [Path.home().resolve()]
        self._queue = queue.Queue()
        self._closed = False
        self._busy = set()
        self._generation = 0
        self._style()
        self.root.columnconfigure(1, weight=1)
        self.root.rowconfigure(0, weight=1)
        self.sidebar = tk.Frame(self.root, background=_PALETTE["nav"], width=220)
        self.sidebar.grid(row=0, column=0, sticky="ns")
        self.sidebar.grid_propagate(False)
        tk.Label(
            self.sidebar,
            text="Единая\nаутентификация",
            font=("Bahnschrift", 18),
            background=_PALETTE["nav"],
            foreground="white",
            justify="left",
            anchor="w",
        ).pack(fill="x", padx=22, pady=(26, 8))
        tk.Label(
            self.sidebar,
            text="УПРАВЛЕНИЕ РАЗВЁРТЫВАНИЕМ",
            font=("Segoe UI", 8),
            background=_PALETTE["nav"],
            foreground="#A9C9C1",
            anchor="w",
        ).pack(fill="x", padx=22, pady=(0, 18))
        self.nav = tk.Frame(self.sidebar, background=_PALETTE["nav"])
        self.nav.pack(fill="both", expand=True)
        self.identity = tk.StringVar(value="Вход не выполнен")
        tk.Label(
            self.sidebar,
            textvariable=self.identity,
            wraplength=180,
            justify="left",
            background=_PALETTE["nav"],
            foreground="#B8D4CF",
            font=("Segoe UI", 10),
        ).pack(fill="x", padx=22, pady=18)
        self.content = ttk.Frame(self.root, style="Page.TFrame")
        self.content.grid(row=0, column=1, sticky="nsew")
        self.content.columnconfigure(0, weight=1)
        self.content.rowconfigure(0, weight=1)
        footer = ttk.Frame(self.root, padding=(18, 7))
        footer.grid(row=1, column=0, columnspan=2, sticky="ew")
        footer.columnconfigure(0, weight=1)
        self.status = tk.StringVar(value="Выберите действие. Соединение ещё не проверено.")
        ttk.Label(footer, textvariable=self.status, style="Muted.TLabel").grid(
            row=0, column=0, sticky="w"
        )
        ttk.Label(footer, text=self.api.base_url, style="Muted.TLabel").grid(
            row=0, column=1, sticky="e"
        )
        self.rebuild_navigation()
        self.show("F01")
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.root.after(60, self._drain)

    def _style(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", font=("Segoe UI", 11), foreground=_PALETTE["ink"])
        style.configure("TFrame", background=_PALETTE["surface"])
        style.configure("Page.TFrame", background=_PALETTE["background"])
        style.configure("TLabel", background=_PALETTE["surface"])
        style.configure(
            "Title.TLabel",
            font=("Bahnschrift", 22),
            background=_PALETTE["background"],
            foreground=_PALETTE["ink"],
        )
        style.configure(
            "Muted.TLabel", foreground=_PALETTE["muted"], background=_PALETTE["background"]
        )
        style.configure(
            "TLabelframe", background=_PALETTE["surface"], bordercolor=_PALETTE["border"]
        )
        style.configure(
            "TLabelframe.Label", font=("Segoe UI", 11, "bold"), background=_PALETTE["surface"]
        )
        style.configure("TEntry", padding=(9, 5), fieldbackground="white")
        style.configure("TCombobox", padding=(9, 5), fieldbackground="white")
        style.configure("TButton", padding=(12, 7), borderwidth=1)
        style.configure(
            "Accent.TButton", background=_PALETTE["accent"], foreground="white", borderwidth=0
        )
        style.map(
            "Accent.TButton",
            background=[("active", "#116651"), ("disabled", "#B2C8C1")],
            foreground=[("disabled", "#F4F8F6")],
        )
        style.configure(
            "Treeview", rowheight=31, background="white", fieldbackground="white", borderwidth=0
        )
        style.configure(
            "Treeview.Heading", font=("Segoe UI", 10, "bold"), background="#E0E9E5", padding=(8, 8)
        )
        style.map(
            "Treeview",
            background=[("selected", "#D4EAE3")],
            foreground=[("selected", _PALETTE["ink"])],
        )

    def form_title(self, form_id):
        return FORM_DEFINITIONS.get(form_id, ("Импорт конфигурации", ""))[0]

    def rebuild_navigation(self):
        for child in self.nav.winfo_children():
            child.destroy()
        menu = tk.Menu(self.root)
        for label, ids in menu_groups(self.session.role):
            submenu = tk.Menu(menu, tearoff=False)
            tk.Label(
                self.nav,
                text=label.upper(),
                font=("Segoe UI", 8, "bold"),
                anchor="w",
                background=_PALETTE["nav"],
                foreground="#91B4AD",
            ).pack(fill="x", padx=22, pady=(10, 3))
            for form_id in ids:
                title = self.form_title(form_id)

                def command(fid=form_id):
                    self.show(fid)

                tk.Button(
                    self.nav,
                    text=title,
                    command=command,
                    anchor="w",
                    relief="flat",
                    borderwidth=0,
                    padx=22,
                    pady=5,
                    font=("Segoe UI", 10),
                    background=_PALETTE["nav"],
                    foreground="white",
                    activebackground=_PALETTE["active"],
                    activeforeground="white",
                    cursor="hand2",
                ).pack(fill="x")
                submenu.add_command(label=title, command=command)
            menu.add_cascade(label=label, menu=submenu)
        self.root.configure(menu=menu)
        username = self.session.principal.get("username", "Вход не выполнен")
        role = {
            "administrator": "Администратор",
            "operator": "Оператор",
            "observer": "Наблюдатель",
        }[self.session.role]
        self.identity.set(username + ("\n" + role if self.session.token else ""))

    def show(self, form_id):
        if form_id not in FORM_DEFINITIONS:
            raise ValueError("Unknown native form.")
        if form_id == "F12" and (not self.session.token or self.session.role != "administrator"):
            self.status.set("Раздел «Администрирование» доступен только администратору.")
            if self.current_form:
                self.forms[self.current_form].notice.set(self.status.get())
            return
        if not self.session.token and form_id not in ("F01", "F06", "F14"):
            self.status.set("Войдите в сервис, чтобы открыть этот раздел.")
            form_id = "F01"
        if form_id not in self.forms:
            module = importlib.import_module("authsvc.client.forms." + FORM_DEFINITIONS[form_id][1])
            self.forms[form_id] = module.Form(self.content, self)
        for page in self.forms.values():
            page.grid_remove()
        page = self.forms[form_id]
        page.grid(row=0, column=0, sticky="nsew")
        self.current_form = form_id
        self.invoke(page, page.activate)

    def invoke(self, source, command):
        try:
            command()
        except ValueError, KeyError, TypeError:
            source.notice.set("Проверьте заполнение полей и выбранную запись.")
        except Exception:
            source.notice.set("Не удалось выполнить действие. Обновите данные и повторите.")

    def request(self, source, method, path, body=None, *, done=None, binary=False):
        # The token is read here, in the interface thread, and travels with the request:
        # a worker that starts late cannot use the session of a later login.
        token = self.session.token or ""
        self.background(
            source,
            lambda: self.api.request(method, path, body, binary=binary, token=token),
            done or source.display,
        )

    def busy(self, source):
        """True while a request started from ``source`` waits for its answer."""
        return id(source) in self._busy

    def background(self, source, work, done):
        if id(source) in self._busy:
            return
        self._busy.add(id(source))
        generation = self._generation
        source.notice.set("Выполняется запрос…")
        self.status.set("Выполняется запрос…")
        for button in source.buttons:
            button.state(["disabled"])

        def thread():
            try:
                result = work()
                error = None
            except ClientError as exc:
                result = None
                error = exc
            except Exception:
                result = None
                error = ClientError("Не удалось выполнить запрос. Обновите данные.")
            self._queue.put((generation, source, done, result, error))

        threading.Thread(target=thread, name="authsvc-http", daemon=True).start()

    def _drain(self):
        if self._closed:
            return
        while True:
            try:
                generation, source, done, result, error = self._queue.get_nowait()
            except queue.Empty:
                break
            if generation != self._generation:
                # The answer belongs to a session that has ended: its windows are
                # closed, and its data must not reach the session of the next login.
                continue
            self._busy.discard(id(source))
            if not source.winfo_exists():
                continue
            for button in source.buttons:
                if getattr(button, "_permission", True) and not getattr(button, "_selected", False):
                    button.state(["!disabled"])
            if error is not None:
                source.notice.set(str(error))
                self.status.set(str(error))
                if error.status == 401 and not self.session.token:
                    if source is not self.forms.get("F01"):
                        # The session ended on the service: its windows and data
                        # close; a failed sign-in keeps the login form as it is.
                        self._end_session()
                    self.rebuild_navigation()
                    self.show("F01")
            else:
                self.status.set("Операция выполнена. Данные получены от сервиса.")
                self.invoke(source, lambda done=done, result=result: done(result))
        self.root.after(60, self._drain)

    def login(self, username, password, *, source=None):
        source = source or self.forms["F01"]

        def request():
            # Both stages run with the new token, but the session is installed only
            # by _logged_in: a failed second stage leaves no token behind.
            result = self.api.authenticate(username, password)
            return result, self.api.request("GET", "/me", token=result["token"])

        self.background(source, request, self._logged_in)

    def _end_session(self):
        """Close the forms and dialogs of the ended session; answers it awaits are dropped."""
        self._generation += 1
        self._busy.clear()
        for window in (*self.forms.values(), *self.dialogs):
            if window.winfo_exists():
                window.destroy()
        self.forms = {}
        self.dialogs = []
        self.context = {}
        self.current_form = None

    def _logged_in(self, signed_in):
        result, principal = signed_in
        self.session.set(result["token"], result["expires_at"], principal)
        self._end_session()
        self.rebuild_navigation()
        self.show("F02")
        self.status.set("Вход выполнен. Выберите проект и обновите список.")

    def logout(self):
        source = self.forms[self.current_form]
        # The logout ends the session that was current when it was requested; the
        # client clears only that session, so a late answer cannot end a newer login.
        token = self.session.token or ""

        def request():
            try:
                self.api.logout(token)
                return True
            except ClientError:
                return False

        self.background(source, request, self._logged_out)

    def _logged_out(self, server_revoked):
        self.session.clear()
        self._end_session()
        self.rebuild_navigation()
        self.show("F01")
        self.status.set(
            "Сессия завершена."
            if server_revoked
            else "Сессия на клиенте завершена; сервис недоступен."
        )

    def close(self):
        self._closed = True
        self.session.clear()
        self.root.destroy()

    def run(self):
        self.root.mainloop()


DesktopApp = ClientApp


def main(base_url="http://127.0.0.1:8765"):
    ClientApp(base_url=base_url).run()


if __name__ == "__main__":
    main()
