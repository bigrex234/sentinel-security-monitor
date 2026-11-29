import sqlite3
import os
from werkzeug.security import generate_password_hash

DATABASE = "instance/sentinel.db"


def init_db():
    os.makedirs("instance", exist_ok=True)

    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    # Store login activity
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS login_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            ip_address TEXT,
            success INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # Store user accounts
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)

    # Create a demo administrator if one doesn't exist
    cursor.execute(
        "SELECT id FROM users WHERE username = ?",
        ("admin",)
    )

    if cursor.fetchone() is None:
        password_hash = generate_password_hash("Sentinel@123")

        cursor.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            ("admin", password_hash)
        )

    connection.commit()
    connection.close()

    print("SENTINEL database initialized successfully!")


if __name__ == "__main__":
    init_db()
