"""
Run the suite against SQLite (default) or PostgreSQL.

With DATABASE_URL=postgresql://... set, every test starts from an empty
schema, the Postgres equivalent of the temporary SQLite file each test
creates.
"""

import os

import pytest

# Tests never reach CERT-In's public website.
os.environ.setdefault("ASTRA_CERTIN", "off")

from app.persistence import database


@pytest.fixture(autouse=True)
def clean_postgres_schema():
    if database.using_postgres():
        with database.get_connection() as connection:
            connection.execute("DROP SCHEMA public CASCADE")
            connection.execute("CREATE SCHEMA public")
    yield
