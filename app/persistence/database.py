"""
ASTRA's database connection: SQLite locally, PostgreSQL when deployed.

- No DATABASE_URL: a local SQLite file (data/astra.db, or ASTRA_DB_PATH).
  This is the default and how ASTRA runs on one machine.
- DATABASE_URL=postgresql://...: a PostgreSQL server such as Neon's free
  tier. Free hosts like Render wipe their disk on every restart, so a
  deployed ASTRA keeps its data in Postgres instead.

The rest of ASTRA is written once, in SQLite-style SQL with "?" or
":name" placeholders. For Postgres, _PostgresConnection translates it
(placeholders, auto-increment columns, REAL precision) and returns rows
that behave like sqlite3.Row (row["column"], dict(row), row.keys()), so
callers do not know which database they use.
"""

import atexit
import os
import re
import sqlite3
from datetime import date, datetime
from decimal import Decimal
from pathlib import Path

from app.domain.errors.models import AstraError, AstraErrorCode


BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

# ASTRA_DB_PATH selects another database, e.g. a separate one for demos.
DATABASE_PATH = Path(os.getenv("ASTRA_DB_PATH") or DATA_DIR / "astra.db")

# postgresql://user:password@host/dbname?sslmode=require
DATABASE_URL = os.getenv("DATABASE_URL", "").strip()


def using_postgres() -> bool:
    return DATABASE_URL.startswith(("postgres://", "postgresql://"))


def get_connection():
    try:
        if using_postgres():
            return _PostgresConnection(_pool().getconn())

        connection = sqlite3.connect(DATABASE_PATH)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    except AstraError:
        raise
    except Exception as exc:
        raise AstraError(
            code=AstraErrorCode.DATABASE_ERROR,
            message="Unable to connect to the ASTRA database.",
            source="database",
            details={"operation": "connect"},
            retryable=True,
        ) from exc


def table_columns(connection, table: str) -> set[str]:
    """Column names of a table (empty if it does not exist)."""
    if isinstance(connection, _PostgresConnection):
        rows = connection.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = ?",
            (table,),
        ).fetchall()
        return {row["column_name"] for row in rows}

    if not re.fullmatch(r"\w+", table):
        raise ValueError(f"Invalid table name: {table}")
    return {row["name"] for row in connection.execute(f"PRAGMA table_info({table})")}


# ============================================================
# PostgreSQL
# ============================================================

_POOL = None


def _pool():
    """
    A small connection pool. Opening a TLS connection to a hosted
    database takes ~100 ms, and ASTRA opens many short-lived connections.
    """
    global _POOL
    if _POOL is None:
        from psycopg_pool import ConnectionPool

        _POOL = ConnectionPool(
            DATABASE_URL,
            min_size=1,
            max_size=int(os.getenv("ASTRA_DB_POOL_SIZE", "5")),
            # Free databases close idle connections; check before use.
            check=ConnectionPool.check_connection,
            open=True,
        )
        atexit.register(_POOL.close)
    return _POOL


_NAMED = re.compile(r"(?<![:\w]):([A-Za-z_]\w*)")


def _translate(sql: str, params):
    """SQLite-style SQL and parameters -> psycopg."""
    if params is None:
        return sql, None

    # A literal % must be doubled once placeholders are used.
    sql = sql.replace("%", "%%")
    if isinstance(params, dict):
        sql = _NAMED.sub(r"%(\1)s", sql)
        params = {key: _adapt(value) for key, value in params.items()}
    else:
        sql = sql.replace("?", "%s")
        params = tuple(_adapt(value) for value in params)
    return sql, params


def _adapt(value):
    # SQLite stores booleans as integers and dates as text; the schema
    # declares INTEGER and TEXT, which Postgres enforces.
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, datetime):
        return value.isoformat(" ")
    if isinstance(value, date):
        return value.isoformat()
    return value


def _translate_ddl(statement: str) -> str:
    statement = re.sub(
        r"\bINTEGER\s+PRIMARY\s+KEY\s+AUTOINCREMENT\b",
        "BIGSERIAL PRIMARY KEY",
        statement,
        flags=re.IGNORECASE,
    )
    # SQLite REAL is 8 bytes; Postgres REAL is 4 and would round EPSS.
    return re.sub(r"\bREAL\b", "DOUBLE PRECISION", statement, flags=re.IGNORECASE)


def _row(row: dict) -> dict:
    # SUM() and AVG() return NUMERIC in Postgres; ASTRA expects numbers.
    return {
        key: (int(value) if value == value.to_integral_value() else float(value))
        if isinstance(value, Decimal)
        else value
        for key, value in row.items()
    }


class _PostgresCursor:
    def __init__(self, cursor, connection):
        self._cursor = cursor
        self._connection = connection

    @property
    def rowcount(self) -> int:
        return self._cursor.rowcount

    @property
    def lastrowid(self):
        # The id generated by the last INSERT on this connection.
        row = self._connection._raw.execute("SELECT lastval() AS id").fetchone()
        return row["id"]

    def fetchone(self):
        row = self._cursor.fetchone()
        return _row(row) if row is not None else None

    def fetchall(self):
        return [_row(row) for row in self._cursor.fetchall()]

    def __iter__(self):
        return iter(self.fetchall())


class _PostgresConnection:
    """The subset of sqlite3.Connection that ASTRA uses."""

    def __init__(self, raw):
        from psycopg.rows import dict_row

        self._raw = raw
        self._raw.row_factory = dict_row

    def execute(self, sql: str, params=None) -> _PostgresCursor:
        if re.match(r"\s*(CREATE|ALTER)\b", sql, re.IGNORECASE):
            sql = _translate_ddl(sql)
        sql, params = _translate(sql, params)
        cursor = self._raw.cursor()
        cursor.execute(sql, params)
        return _PostgresCursor(cursor, self)

    def executescript(self, script: str) -> None:
        for statement in script.split(";"):
            if statement.strip():
                self._raw.execute(_translate_ddl(statement))

    def commit(self) -> None:
        self._raw.commit()

    def rollback(self) -> None:
        self._raw.rollback()

    def close(self) -> None:
        if self._raw is not None:
            if not self._raw.closed:
                self._raw.rollback()  # discard anything not committed
            _pool().putconn(self._raw)
            self._raw = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        try:
            if exc_type is None:
                self._raw.commit()
            else:
                self._raw.rollback()
        finally:
            self.close()
        return False
