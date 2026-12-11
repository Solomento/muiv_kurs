"""Native Tk construction checks with a synthetic session; no server verdict claimed."""

from types import SimpleNamespace

import pytest

pytestmark = pytest.mark.client_gui


def test_all_fourteen_forms_construct_and_fit_native_container():
    import tkinter as tk

    from authsvc.client.app import ClientApp
    from authsvc.client.menu import FORM_DEFINITIONS
    from authsvc.client.session_store import SessionStore

    root = tk.Tk()
    session = SessionStore()
    api = SimpleNamespace(base_url="http://127.0.0.1:8765", session=session)
    app = ClientApp(root, api=api)
    try:
        root.update_idletasks()
        assert app.forms["F01"].winfo_exists()
        session.set(
            "synthetic-ui-token",
            "2099-01-01T00:00:00Z",
            {"username": "synthetic-ui-admin", "assignments": [{"role_code": "administrator"}]},
        )
        app.rebuild_navigation()
        for form_id in FORM_DEFINITIONS:
            if form_id == "F01":
                continue
            app.show(form_id)
            root.update_idletasks()
            form = app.forms[form_id]
            assert form.winfo_exists()
            assert form.winfo_width() > 800
            assert (
                form.actions.winfo_rootx() + form.actions.winfo_width()
                <= root.winfo_rootx() + root.winfo_width()
            )
        assert len(app.forms) == 14
    finally:
        app.close()


def test_password_entries_mask_native_display():
    import tkinter as tk

    from authsvc.client.app import ClientApp

    root = tk.Tk()
    app = ClientApp(root)
    try:
        login = app.forms["F01"]
        entries = [
            child for child in login.editor.winfo_children() if child.winfo_class() == "TEntry"
        ]
        assert any(entry.cget("show") for entry in entries)
        assert app.session.token is None
    finally:
        app.close()
