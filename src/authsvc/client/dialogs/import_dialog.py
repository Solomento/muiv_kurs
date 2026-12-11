"""OS file selection, canonical bounds, closed preview, and server-authorized import."""

from __future__ import annotations

import json
import tkinter as tk
from tkinter import filedialog, ttk
from tkinter.scrolledtext import ScrolledText

from authsvc.client.import_validation import ImportValidationError, parse_import
from authsvc.client.paths_guard import PathGuardError, resolve_allowed_path


class ImportDialog(tk.Toplevel):
    def __init__(self, app, environment_id):
        super().__init__(app.root)
        self.app = app
        self.environment_id = environment_id
        self.title("Импорт конфигурации")
        self.geometry("920x650")
        self.minsize(760, 540)
        self.transient(app.root)
        self.data = None
        self.selected_path = None
        self.buttons = []
        self.columnconfigure(0, weight=1)
        self.rowconfigure(3, weight=1)
        ttk.Label(self, text="Импорт конфигурации среды", font=("Bahnschrift", 19)).grid(
            row=0, column=0, sticky="w", padx=24, pady=(22, 8)
        )
        self.path = tk.StringVar(value="Файл не выбран")
        ttk.Entry(self, textvariable=self.path, state="readonly").grid(
            row=1, column=0, sticky="ew", padx=24, pady=8
        )
        button_row = ttk.Frame(self)
        button_row.grid(row=2, column=0, sticky="w", padx=24, pady=8)
        select = ttk.Button(button_row, text="Выбрать JSON", command=self.select)
        select.pack(side="left", padx=(0, 10))
        self.apply_button = ttk.Button(button_row, text="Применить к среде", command=self.apply)
        self.apply_button.pack(side="left")
        self.apply_button.state(["disabled"])
        self.buttons = [select, self.apply_button]
        self.preview = ScrolledText(self, wrap="word", font=("Cascadia Code", 10), padx=12, pady=12)
        self.preview.grid(row=3, column=0, sticky="nsew", padx=24, pady=8)
        self.preview.configure(state="disabled")
        self.notice = tk.StringVar(
            value="Выберите JSON в разрешённой папке. Значения секретов импортировать нельзя."
        )
        ttk.Label(self, textvariable=self.notice, wraplength=850).grid(
            row=4, column=0, sticky="w", padx=24, pady=(8, 20)
        )
        self.protocol("WM_DELETE_WINDOW", self.close)
        self.bind("<Escape>", lambda _event: self.close())

    def close(self):
        # The answer of a saved import refreshes the open environment card, and an
        # answer for a closed window is dropped; the window therefore stays open
        # until the service has answered.
        if self.app.busy(self):
            self.notice.set("Дождитесь ответа сервиса: импорт ещё сохраняется.")
            return
        self.destroy()

    def select(self):
        selected = filedialog.askopenfilename(
            parent=self,
            title="Открыть конфигурацию JSON",
            initialdir=str(self.app.allowed_roots[0]),
            filetypes=[("JSON", "*.json")],
        )
        if not selected:
            return
        self.path.set(selected)
        self.data = None
        self.apply_button.state(["disabled"])
        try:
            path = resolve_allowed_path(self.app.allowed_roots, selected, must_exist=True)
            with path.open("rb") as handle:
                raw = handle.read(256 * 1024 + 1)
            data = parse_import(raw)
        except (PathGuardError, ImportValidationError, OSError) as exc:
            self.notice.set(
                str(exc)
                if isinstance(exc, (PathGuardError, ImportValidationError))
                else "Файл недоступен для чтения."
            )
            return
        self.selected_path = path
        self.data = data
        self.preview.configure(state="normal")
        self.preview.delete("1.0", "end")
        self.preview.insert("1.0", json.dumps(data, ensure_ascii=False, indent=2))
        self.preview.configure(state="disabled")
        if self.app.session.role != "observer":
            self.apply_button.state(["!disabled"])
        self.notice.set("JSON проверен локально. Окончательную проверку и запись выполнит сервис.")

    def apply(self):
        if self.data is None:
            self.notice.set("Сначала выберите корректный JSON-файл.")
            return
        from urllib.parse import quote

        self.app.request(
            self,
            "POST",
            "/environments/" + quote(self.environment_id, safe="") + "/config:import",
            self.data,
            done=self.display,
        )

    def display(self, row):
        self.notice.set("Конфигурация сохранена сервисом.")
        if not (isinstance(row, dict) and row.get("id")):
            return
        current = self.app.context.get("environment") or {}
        if current.get("id") not in (None, "", row["id"]):
            # Another environment was opened while the import was being saved.
            return
        self.app.context["environment"] = row
        # A form F05 still open for this environment shows the imported settings,
        # so saving it without edits does not write back the ports shown before.
        form = self.app.forms.get("F05")
        if form is not None and form.value("id") == row["id"]:
            form.activate()
