"""A table-scoped schema oracle for the integration tests.

The oracle reads the live catalogue of a database and returns a structured
snapshot: for every table it records the columns with their type, nullability
and default semantics, the primary key, the foreign keys with their target
columns and delete actions, the check constraints with their expression, the
unique constraints and the indexes with their definition and their partial
predicate.

Two snapshots can be compared with :func:`compare_snapshots`, which reports
the differences table by table.  The oracle never compares a substring of the
whole schema: every difference is reported for one named table and one named
object.

The declarative metadata carries no guards and no ACLs, so the relational
snapshot above can never prove them.  :func:`snapshot_protections` is the
separate, focused protection contract: it captures the trigger functions with
their full definition, the triggers with their binding and enabledness, the
normalised ACL of the database, of the schema, of every table and sequence,
of every column and of every function - with the grantee, the grantor and
the grant option of every entry - and the default-ACL entries.  The stored
ACLs are normalised with the default ACL of the owner, so an untouched default
and its materialised form are one state and the snapshot never reports a
difference that is only the materialisation of an implicit default.

The two oracles are deliberately kept apart: a relational difference must
never be able to mask a missing guard, and a guard difference must never be
reported as relational drift.
"""

from __future__ import annotations

from typing import Any

import psycopg

__all__ = [
    "compare_protections",
    "compare_snapshots",
    "snapshot_protections",
    "snapshot_schema",
]

_EXCLUDED_TABLES = frozenset({"alembic_version"})

_DELETE_ACTIONS = {
    "a": "NO ACTION",
    "r": "RESTRICT",
    "c": "CASCADE",
    "n": "SET NULL",
    "d": "SET DEFAULT",
}

_COLUMNS_QUERY = """
SELECT c.relname,
       a.attname,
       format_type(a.atttypid, a.atttypmod),
       a.attnotnull,
       pg_get_expr(d.adbin, d.adrelid)
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
WHERE n.nspname = 'public' AND c.relkind = 'r'
ORDER BY c.relname, a.attnum
"""

_CONSTRAINTS_QUERY = """
SELECT c.relname,
       con.conname,
       con.contype,
       pg_get_constraintdef(con.oid),
       ARRAY(
           SELECT att.attname
           FROM unnest(con.conkey) WITH ORDINALITY AS keys(attnum, ord)
           JOIN pg_attribute att ON att.attrelid = con.conrelid AND att.attnum = keys.attnum
           ORDER BY keys.ord
       ),
       refc.relname,
       ARRAY(
           SELECT att.attname
           FROM unnest(con.confkey) WITH ORDINALITY AS keys(attnum, ord)
           JOIN pg_attribute att ON att.attrelid = con.confrelid AND att.attnum = keys.attnum
           ORDER BY keys.ord
       ),
       con.confdeltype
FROM pg_constraint con
JOIN pg_class c ON c.oid = con.conrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN pg_class refc ON refc.oid = con.confrelid
WHERE n.nspname = 'public' AND con.contype IN ('p', 'u', 'f', 'c')
ORDER BY c.relname, con.conname
"""

_INDEXES_QUERY = """
SELECT c.relname,
       i.relname,
       idx.indisunique,
       idx.indisprimary,
       pg_get_indexdef(idx.indexrelid),
       pg_get_expr(idx.indpred, idx.indrelid),
       ARRAY(
           SELECT att.attname
           FROM unnest(idx.indkey) WITH ORDINALITY AS keys(attnum, ord)
           JOIN pg_attribute att ON att.attrelid = idx.indrelid AND att.attnum = keys.attnum
           WHERE keys.attnum > 0
           ORDER BY keys.ord
       )
FROM pg_index idx
JOIN pg_class c ON c.oid = idx.indrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_class i ON i.oid = idx.indexrelid
WHERE n.nspname = 'public'
ORDER BY c.relname, i.relname
"""


def snapshot_schema(connection: psycopg.Connection[Any]) -> dict[str, Any]:
    """Return the table-scoped snapshot of the public schema."""

    tables: dict[str, Any] = {}
    with connection.cursor() as cursor:
        cursor.execute(_COLUMNS_QUERY)
        for table, column, type_name, not_null, default in cursor.fetchall():
            entry = tables.setdefault(
                table,
                {
                    "columns": {},
                    "primary_key": [],
                    "foreign_keys": {},
                    "checks": {},
                    "uniques": {},
                    "indexes": {},
                },
            )
            entry["columns"][column] = {
                "type": type_name,
                "not_null": bool(not_null),
                "default": default,
            }
        cursor.execute(_CONSTRAINTS_QUERY)
        for (
            table,
            name,
            contype,
            definition,
            columns,
            referenced_table,
            referenced_columns,
            delete_action,
        ) in cursor.fetchall():
            entry = tables.setdefault(
                table,
                {
                    "columns": {},
                    "primary_key": [],
                    "foreign_keys": {},
                    "checks": {},
                    "uniques": {},
                    "indexes": {},
                },
            )
            if contype == "p":
                entry["primary_key"] = list(columns)
            elif contype == "u":
                entry["uniques"][name] = list(columns)
            elif contype == "f":
                entry["foreign_keys"][name] = {
                    "columns": list(columns),
                    "references": f"{referenced_table}({','.join(referenced_columns)})",
                    "on_delete": _DELETE_ACTIONS.get(delete_action, delete_action),
                    "definition": definition,
                }
            else:
                entry["checks"][name] = definition
        cursor.execute(_INDEXES_QUERY)
        for (
            table,
            name,
            is_unique,
            is_primary,
            definition,
            predicate,
            columns,
        ) in cursor.fetchall():
            entry = tables.setdefault(
                table,
                {
                    "columns": {},
                    "primary_key": [],
                    "foreign_keys": {},
                    "checks": {},
                    "uniques": {},
                    "indexes": {},
                },
            )
            entry["indexes"][name] = {
                "unique": bool(is_unique),
                "primary": bool(is_primary),
                "columns": list(columns),
                "predicate": predicate,
                "definition": definition,
            }
    return {
        table: value for table, value in tables.items() if table not in _EXCLUDED_TABLES
    }


def compare_snapshots(
    left: dict[str, Any],
    right: dict[str, Any],
) -> list[str]:
    """Return one readable line per difference between two snapshots."""

    differences: list[str] = []
    left_tables = set(left)
    right_tables = set(right)
    for table in sorted(left_tables - right_tables):
        differences.append(f"table only in the first snapshot: {table}")
    for table in sorted(right_tables - left_tables):
        differences.append(f"table only in the second snapshot: {table}")
    for table in sorted(left_tables & right_tables):
        first = left[table]
        second = right[table]
        for section in ("columns", "foreign_keys", "checks", "uniques", "indexes"):
            first_items = first[section]
            second_items = second[section]
            for name in sorted(set(first_items) - set(second_items)):
                differences.append(f"{table}.{section}: only in the first snapshot: {name}")
            for name in sorted(set(second_items) - set(first_items)):
                differences.append(f"{table}.{section}: only in the second snapshot: {name}")
            for name in sorted(set(first_items) & set(second_items)):
                if first_items[name] != second_items[name]:
                    differences.append(f"{table}.{section}: {name} differs")
        if first["primary_key"] != second["primary_key"]:
            differences.append(f"{table}.primary_key: differs")
    return differences


_FUNCTIONS_QUERY = """
SELECT p.proname, pg_get_functiondef(p.oid)
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
WHERE n.nspname = 'public'
ORDER BY p.proname
"""

_TRIGGERS_QUERY = """
SELECT c.relname, t.tgname, pg_get_triggerdef(t.oid), t.tgenabled
FROM pg_trigger t
JOIN pg_class c ON c.oid = t.tgrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND NOT t.tgisinternal
ORDER BY c.relname, t.tgname
"""

#: The full normalised ACL of every table and sequence of the schema.  The
#: stored ACL is normalised with the default ACL of the owner, so the
#: untouched default and its materialised form are one state and a difference
#: is never an artefact of the materialisation.  Every grantee is captured -
#: not only the roles of the contract - together with the grantor and the
#: grant option.
_TABLE_ACL_QUERY = """
SELECT c.relname,
       coalesce(array_agg(coalesce(r.rolname, 'PUBLIC')
                          || ':' || coalesce(g.rolname, 'PUBLIC')
                          || ':' || acl.privilege_type
                          || ':' || (CASE WHEN acl.is_grantable THEN 'GRANTABLE' ELSE 'NOGRANT' END)
                          ORDER BY coalesce(r.rolname, 'PUBLIC')
                                   || ':' || coalesce(g.rolname, 'PUBLIC')
                                   || ':' || acl.privilege_type
                                   || ':' ||
                                       (CASE WHEN acl.is_grantable
                                             THEN 'GRANTABLE' ELSE 'NOGRANT' END)),
                '{}')
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
LEFT JOIN LATERAL aclexplode(coalesce(
    c.relacl,
    acldefault(CASE c.relkind WHEN 'S' THEN 'S'::"char" ELSE 'r'::"char" END, c.relowner)
)) acl ON true
LEFT JOIN pg_roles r ON r.oid = acl.grantee
LEFT JOIN pg_roles g ON g.oid = acl.grantor
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'S')
GROUP BY c.relname ORDER BY c.relname
"""

#: The column level ACLs of the schema, keyed by table and column.  A column
#: without an explicit ACL is not an entry: its privileges are the ones of
#: the table.
_COLUMN_ACL_QUERY = """
SELECT c.relname,
       a.attname,
       coalesce(array_agg(coalesce(r.rolname, 'PUBLIC')
                          || ':' || coalesce(g.rolname, 'PUBLIC')
                          || ':' || acl.privilege_type
                          || ':' || (CASE WHEN acl.is_grantable THEN 'GRANTABLE' ELSE 'NOGRANT' END)
                          ORDER BY coalesce(r.rolname, 'PUBLIC')
                                   || ':' || coalesce(g.rolname, 'PUBLIC')
                                   || ':' || acl.privilege_type
                                   || ':' ||
                                       (CASE WHEN acl.is_grantable
                                             THEN 'GRANTABLE' ELSE 'NOGRANT' END)),
                '{}')
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
LEFT JOIN LATERAL aclexplode(a.attacl) acl ON true
LEFT JOIN pg_roles r ON r.oid = acl.grantee
LEFT JOIN pg_roles g ON g.oid = acl.grantor
WHERE n.nspname = 'public' AND c.relkind = 'r'
  AND a.attacl IS NOT NULL AND cardinality(a.attacl) > 0
GROUP BY c.relname, a.attname ORDER BY c.relname, a.attname
"""

#: The identity, the owner and the EXECUTE ACL of every function of the
#: schema.  The stored ACL is normalised with the default ACL of the owner,
#: so a function without an explicit ACL carries the default EXECUTE grant.
_FUNCTION_ACL_QUERY = """
SELECT p.proname,
       pg_get_function_identity_arguments(p.oid),
       p.proowner::regrole::text,
       coalesce(array_agg(coalesce(r.rolname, 'PUBLIC')
                          || ':' || coalesce(g.rolname, 'PUBLIC')
                          || ':' || acl.privilege_type
                          || ':' || (CASE WHEN acl.is_grantable THEN 'GRANTABLE' ELSE 'NOGRANT' END)
                          ORDER BY coalesce(r.rolname, 'PUBLIC')
                                   || ':' || coalesce(g.rolname, 'PUBLIC')
                                   || ':' || acl.privilege_type
                                   || ':' ||
                                       (CASE WHEN acl.is_grantable
                                             THEN 'GRANTABLE' ELSE 'NOGRANT' END)),
                '{}')
FROM pg_proc p
JOIN pg_namespace n ON n.oid = p.pronamespace
LEFT JOIN LATERAL aclexplode(coalesce(p.proacl, acldefault('f'::"char", p.proowner))) acl ON true
LEFT JOIN pg_roles r ON r.oid = acl.grantee
LEFT JOIN pg_roles g ON g.oid = acl.grantor
WHERE n.nspname = 'public'
GROUP BY p.proname, p.oid, p.proowner ORDER BY p.proname, p.oid
"""

_DATABASE_ACL_QUERY = """
SELECT coalesce(array_agg(coalesce(r.rolname, 'PUBLIC')
                          || ':' || coalesce(g.rolname, 'PUBLIC')
                          || ':' || acl.privilege_type
                          || ':' || (CASE WHEN acl.is_grantable THEN 'GRANTABLE' ELSE 'NOGRANT' END)
                          ORDER BY coalesce(r.rolname, 'PUBLIC')
                                   || ':' || coalesce(g.rolname, 'PUBLIC')
                                   || ':' || acl.privilege_type
                                   || ':' ||
                                       (CASE WHEN acl.is_grantable
                                             THEN 'GRANTABLE' ELSE 'NOGRANT' END)),
                '{}')
FROM aclexplode(coalesce(
    (SELECT datacl FROM pg_database WHERE datname = current_database()),
    acldefault('d'::"char", (SELECT datdba FROM pg_database WHERE datname = current_database()))
)) acl
LEFT JOIN pg_roles r ON r.oid = acl.grantee
LEFT JOIN pg_roles g ON g.oid = acl.grantor
"""

_SCHEMA_ACL_QUERY = """
SELECT coalesce(array_agg(coalesce(r.rolname, 'PUBLIC')
                          || ':' || coalesce(g.rolname, 'PUBLIC')
                          || ':' || acl.privilege_type
                          || ':' || (CASE WHEN acl.is_grantable THEN 'GRANTABLE' ELSE 'NOGRANT' END)
                          ORDER BY coalesce(r.rolname, 'PUBLIC')
                                   || ':' || coalesce(g.rolname, 'PUBLIC')
                                   || ':' || acl.privilege_type
                                   || ':' ||
                                       (CASE WHEN acl.is_grantable
                                             THEN 'GRANTABLE' ELSE 'NOGRANT' END)),
                '{}')
FROM aclexplode(coalesce(
    (SELECT nspacl FROM pg_namespace WHERE nspname = 'public'),
    acldefault('n'::"char", (SELECT nspowner FROM pg_namespace WHERE nspname = 'public'))
)) acl
LEFT JOIN pg_roles r ON r.oid = acl.grantee
LEFT JOIN pg_roles g ON g.oid = acl.grantor
"""

_DEFAULT_ACL_QUERY = """
SELECT coalesce(array_agg(
          (CASE WHEN d.defaclnamespace = 0 THEN 'GLOBAL' ELSE n.nspname END)
          || ':' || coalesce(grantee_role.rolname, 'PUBLIC')
          || ':' || coalesce(grantor_role.rolname, 'UNKNOWN')
          || ':' || d.defaclobjtype::text
          || ':' || acl.privilege_type
          || ':' || (CASE WHEN acl.is_grantable THEN 'GRANTABLE' ELSE 'NOGRANT' END)
          ORDER BY (CASE WHEN d.defaclnamespace = 0 THEN 'GLOBAL' ELSE n.nspname END),
                   coalesce(grantee_role.rolname, 'PUBLIC'),
                   coalesce(grantor_role.rolname, 'UNKNOWN'),
                   d.defaclobjtype::text, acl.privilege_type), '{}')
FROM pg_default_acl d
LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace
LEFT JOIN aclexplode(d.defaclacl) acl ON true
LEFT JOIN pg_roles grantee_role ON grantee_role.oid = acl.grantee
LEFT JOIN pg_roles grantor_role ON grantor_role.oid = acl.grantor
WHERE d.defaclnamespace = 0 OR n.nspname = 'public'
"""


def snapshot_protections(connection: psycopg.Connection[Any]) -> dict[str, Any]:
    """Return the protection snapshot of the public schema.

    The snapshot covers exactly what revision 0002 installs and nothing the
    declarative metadata can express: guard function definitions, trigger
    bindings and enabledness, the effective PUBLIC and runtime privileges, and
    the default-ACL entries (of which the revision installs none).
    """

    functions: dict[str, str] = {}
    triggers: dict[str, dict[str, str]] = {}
    table_grants: dict[str, list[str]] = {}
    column_grants: dict[str, list[str]] = {}
    function_acl: dict[str, dict[str, Any]] = {}
    with connection.cursor() as cursor:
        cursor.execute(_FUNCTIONS_QUERY)
        for name, definition in cursor.fetchall():
            functions[name] = definition
        cursor.execute(_TRIGGERS_QUERY)
        for table, name, definition, enabled in cursor.fetchall():
            triggers[name] = {
                "table": table,
                "definition": definition,
                "enabled": enabled,
            }
        cursor.execute(_TABLE_ACL_QUERY)
        for table, grants in cursor.fetchall():
            table_grants[table] = list(grants)
        cursor.execute(_COLUMN_ACL_QUERY)
        for table, column, grants in cursor.fetchall():
            column_grants[f"{table}.{column}"] = list(grants)
        cursor.execute(_FUNCTION_ACL_QUERY)
        for name, arguments, owner, grants in cursor.fetchall():
            function_acl[f"{name}({arguments})"] = {
                "owner": owner,
                "acl": list(grants),
            }
        cursor.execute(_DATABASE_ACL_QUERY)
        database_acl = list(cursor.fetchone()[0])
        cursor.execute(_SCHEMA_ACL_QUERY)
        schema_acl = list(cursor.fetchone()[0])
        cursor.execute(_DEFAULT_ACL_QUERY)
        default_acl = list(cursor.fetchone()[0])
    return {
        "functions": functions,
        "triggers": triggers,
        "table_grants": table_grants,
        "column_grants": column_grants,
        "function_acl": function_acl,
        "database_acl": sorted(database_acl),
        "schema_acl": sorted(schema_acl),
        "default_acl": sorted(default_acl),
    }


def compare_protections(
    left: dict[str, Any],
    right: dict[str, Any],
) -> list[str]:
    """Return one readable line per difference between two protection snapshots."""

    differences: list[str] = []
    for section in ("functions", "triggers", "table_grants", "column_grants", "function_acl"):
        first = left[section]
        second = right[section]
        for name in sorted(set(first) - set(second)):
            differences.append(f"protections.{section}: only in the first snapshot: {name}")
        for name in sorted(set(second) - set(first)):
            differences.append(f"protections.{section}: only in the second snapshot: {name}")
        for name in sorted(set(first) & set(second)):
            if first[name] != second[name]:
                differences.append(f"protections.{section}: {name} differs")
    for section in ("database_acl", "schema_acl", "default_acl"):
        if left[section] != right[section]:
            differences.append(f"protections.{section}: differs")
    return differences
