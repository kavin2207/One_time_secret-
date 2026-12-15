import sqlite3
import time
from pathlib import Path

DB_PATH = Path(__file__).parent / "secrets.db"

def _get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH,timeout=5.0)
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn

def init_db() -> None:
    with _get_conn() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS secrets (
            id TEXT PRIMARY KEY,
            ciphertext TEXT NOT NULL,
            expires_at REAL NOT NULL
        )""")

        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_secrets_expires_at
            ON secrets(expires_at)
        """)

def save_secret(secret_id: str, ciphertext: str, ttl: int)-> None:

    now =time.time()
    expires_at=now+ttl
    with _get_conn() as conn:
        # Opportunistic TTL cleanup so unread secrets don't pile up
        conn.execute("DELETE FROM secrets WHERE expires_at <= ?", (now,))
        conn.execute(
            "INSERT INTO secrets (id, ciphertext, expires_at) VALUES (?, ?, ?)",
            (secret_id, ciphertext, expires_at),
        )

def pop_secret(secret_id:str)->str|None:
    now = time.time()
    with _get_conn() as conn:
        row = conn.execute(
            "DELETE FROM secrets WHERE id = ? RETURNING ciphertext, expires_at",
            (secret_id,),
        ).fetchone()

    if not row:
        return None

    ciphertext, expire_at = row

    if expire_at<=now:
        return None

    return ciphertext