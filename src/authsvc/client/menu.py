"""Five functional groups and an administrator-only sixth group."""

FORM_DEFINITIONS = {
    "F01": ("Вход", "f01_login"),
    "F02": ("Проекты", "f02_project_list"),
    "F03": ("Карточка проекта", "f03_project_edit"),
    "F04": ("Среды", "f04_environment_list"),
    "F05": ("Карточка среды", "f05_environment_edit"),
    "F06": ("Соединение и папки", "f06_connections_settings"),
    "F07": ("Настройка IAM", "f07_iam_config"),
    "F08": ("План и согласование", "f08_plan_approval"),
    "F09": ("Управление запуском", "f09_run_control"),
    "F10": ("Журнал аудита", "f10_audit_journal"),
    "F11": ("Экспорт отчёта", "f11_export"),
    "F12": ("Администрирование", "f12_admin_panel"),
    "F13": ("Личный кабинет", "f13_personal_area"),
    "F14": ("Справка", "f14_help"),
}
_GROUPS = (
    ("Проекты", ("F02", "F03")),
    ("Среды", ("F04", "F05")),
    ("Развёртывание", ("F07", "F08", "F09")),
    ("Отчёты", ("F10", "F11")),
    ("Настройки / Справка", ("F06", "F13", "F14")),
)


def menu_groups(role):
    return (*_GROUPS, ("Администрирование", ("F12",))) if role == "administrator" else _GROUPS
