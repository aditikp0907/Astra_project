import os
from pathlib import Path
import sqlite3

from app.domain.errors.models import AstraError, AstraErrorCode


BASE_DIR = Path(__file__).resolve().parents[2]
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)

# ASTRA_DB_PATH selects another database, e.g. a separate one for demos.
DATABASE_PATH = Path(os.getenv("ASTRA_DB_PATH") or DATA_DIR / "astra.db")


def get_connection() -> sqlite3.Connection:
    try:
        connection = sqlite3.connect(DATABASE_PATH)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection
    except sqlite3.Error as exc:
        raise AstraError(
            code=AstraErrorCode.DATABASE_ERROR,
            message="Unable to connect to the ASTRA database.",
            source="database",
            details={"operation": "connect"},
            retryable=True,
        ) from exc
