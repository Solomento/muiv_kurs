"""Shared native controls and asynchronous HTTP actions, without business logic."""

from __future__ import annotations

import json
import tkinter as tk
from tkinter import ttk
from tkinter.scrolledtext import ScrolledText
from urllib.parse import quote


class BaseForm(ttk.Frame):
    form_id = ""
    caption = ""

    def __init__(self, parent, app):
        super().__init__(parent, style="Page.TFrame", padding=(28, 20))
        self.app = app
        self.fields = {}
        self.choices = {}
        self.buttons = []
        self.rows = {}
        self.columnconfigure(0, weight=1)
        self.rowconfigure(3, weight=1)
        ttk.Label(self, text=app.form_title(self.form_id), style="Title.TLabel").grid(
            row=0, column=0, sticky="w"
        )
        ttk.Label(self, text=self.caption, style="Muted.TLabel", wraplength=900).grid(
            row=1, column=0, sticky="w", pady=(6, 20)
        )
        self.editor = ttk.LabelFrame(self, text="Параметры", padding=16)
        self.editor.grid(row=2, column=0, sticky="ew")
        self.editor.columnconfigure(1, weight=1)
        self.editor.columnconfigure(3, weight=1)
        self.body = ttk.Frame(self, style="Page.TFrame")
        self.body.grid(row=3, column=0, sticky="nsew", pady=(18, 0))
        self.body.columnconfigure(0, weight=1)
        self.body.rowconfigure(1, weight=1)
        self.actions = ttk.Frame(self.editor)
        self._field_row = 0
        self.notice = tk.StringVar(value="Данных пока нет. Выберите запись или выполните чтение.")
        ttk.Label(self.body, textvariable=self.notice, style="Muted.TLabel", wraplength=900).grid(
            row=0, column=0, sticky="w", pady=(0, 8)
        )
        self.detail = ScrolledText(
            self.body,
            height=9,
            wrap="word",
            font=("Cascadia Code", 10),
            background="#FFFFFF",
            foreground="#18343B",
            relief="flat",
            padx=14,
            pady=12,
        )
        self.detail.grid(row=1, column=0, sticky="nsew")
        self.detail.configure(state="disabled")
        self.build()
        self.actions.grid(
            row=self._field_row + 1, column=0, columnspan=4, sticky="ew", pady=(16, 0)
        )

    def build(self):
        pass

    def field(self, key, label, default="", *, secret=False, readonly=False, choices=None):
        row = self._field_row
        self._field_row += 1
        ttk.Label(self.editor, text=label).grid(row=row, column=0, sticky="w", padx=(0, 16), pady=5)
        # A choice is a code or a (code, label) pair: the list shows labels, value() returns codes.
        labels = dict(item if isinstance(item, tuple) else (item, item) for item in choices or ())
        if labels:
            self.choices[key] = labels
        variable = tk.StringVar(value=labels.get(str(default), str(default)))
        self.fields[key] = variable
        widget = (
            ttk.Combobox(
                self.editor, textvariable=variable, values=list(labels.values()), state="readonly"
            )
            if labels
            else ttk.Entry(
                self.editor,
                textvariable=variable,
                show="●" if secret else "",
                state="readonly" if readonly else "normal",
            )
        )
        widget.grid(row=row, column=1, columnspan=3, sticky="ew", pady=5)
        return variable

    def action(self, label, command, *, write=False, admin=False, selected=False):
        button = ttk.Button(
            self.actions,
            text=label,
            command=lambda: self.app.invoke(self, command),
            style="Accent.TButton" if not self.buttons else "TButton",
        )
        button.grid(
            row=len(self.buttons) // 4,
            column=len(self.buttons) % 4,
            sticky="w",
            padx=(0, 8),
            pady=(0, 6),
        )
        self.buttons.append(button)
        button._permission = not (admin and self.app.session.role != "administrator") and not (
            write and self.app.session.role == "observer"
        )
        button._selected = selected
        if not button._permission or selected:
            button.state(["disabled"])
        return button

    def value(self, key):
        text = self.fields[key].get().strip()
        codes = {label: code for code, label in self.choices.get(key, {}).items()}
        return codes.get(text, text)

    def set_choice(self, key, code):
        self.fields[key].set(self.choices.get(key, {}).get(code, code))

    def integer(self, key):
        return int(self.value(key))

    def path_id(self, key):
        return quote(self.value(key), safe="")

    def request(self, method, path, body=None, *, done=None, binary=False):
        self.app.request(self, method, path, body, done=done or self.display, binary=binary)

    def display(self, value):
        if hasattr(self, "tree"):
            self.tree.grid_remove()
        self.detail.grid(row=1, column=0, sticky="nsew")
        self.notice.set(
            "Данные получены." if value else "Данных пока нет. Уточните выбор или создайте запись."
        )
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert(
            "1.0",
            json.dumps(value, ensure_ascii=False, indent=2)
            if value is not None
            else "Операция выполнена.",
        )
        self.detail.configure(state="disabled")

    def table(self, columns):
        self.detail.grid_remove()
        self.tree = ttk.Treeview(
            self.body,
            columns=tuple(key for key, _ in columns),
            show="headings",
            selectmode="browse",
            takefocus=True,
            height=9,
        )
        for key, title in columns:
            self.tree.heading(key, text=title)
            self.tree.column(key, width=190, minwidth=90, stretch=True)
        self.tree.grid(row=1, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(self.body, orient="vertical", command=self.tree.yview)
        scroll.grid(row=1, column=1, sticky="ns")
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.bind("<<TreeviewSelect>>", self._selection)
        self.tree.bind("<Return>", lambda _event: self.open_selected())

    def show_rows(self, rows):
        self.detail.grid_remove()
        self.tree.grid(row=1, column=0, sticky="nsew")
        self.tree.delete(*self.tree.get_children())
        self.rows = {}
        rows = rows or []
        if isinstance(rows, dict):
            rows = rows.get("items", rows.get("rows", []))
        for index, row in enumerate(rows):
            ident = str(row.get("id", index))
            self.rows[ident] = row
            values = [_cell(row.get(key)) for key in self.tree["columns"]]
            self.tree.insert("", "end", iid=ident, values=values)
        self.notice.set(
            f"Записей: {len(rows)}. Выберите строку и нажмите «Открыть»."
            if rows
            else "Записей пока нет. Измените фильтр или создайте новую запись."
        )
        self._selection()

    def _selection(self, _event=None):
        for button in self.buttons:
            if button._selected:
                button.state(
                    ["!disabled"] if self.tree.selection() and button._permission else ["disabled"]
                )

    def selected(self):
        selection = self.tree.selection()
        return self.rows.get(selection[0]) if selection else None

    def open_selected(self):
        row = self.selected()
        if row is not None:
            self.display(row)
        else:
            self.notice.set("Выберите запись в таблице.")

    def activate(self):
        pass


def _cell(value):
    if isinstance(value, bool):
        return "да" if value else "нет"
    return "" if value is None else str(value)
