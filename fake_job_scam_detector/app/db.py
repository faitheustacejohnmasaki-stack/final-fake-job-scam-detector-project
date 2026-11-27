"""SQLite database layer (dev.db). Every query is parameterised with ? placeholders (restriction R2)."""
import os
import sqlite3

from flask import current_app, g


class Database:
    def __init__(self, path):
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")

    def query(self, sql, args=(), one=False):
        rows = [dict(r) for r in self.conn.execute(sql, tuple(args)).fetchall()]
        return (rows[0] if rows else None) if one else rows

    def execute(self, sql, args=()):
        cur = self.conn.execute(sql, tuple(args))
        self.conn.commit()
        return cur.lastrowid

    def run_script(self, script):
        self.conn.executescript(script)
        self.conn.commit()

    def close(self):
        self.conn.close()


def get_db():
    if "db" not in g:
        g.db = Database(current_app.config["DATABASE_PATH"])
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    """Create the tables and the starter detection rules."""
    from .seed import SEED_RULES
    db = get_db()
    with open(os.path.join(os.path.dirname(current_app.root_path), "schema.sql"), encoding="utf8") as f:
        db.run_script(f.read())
    if not db.query("SELECT rule_id FROM detection_rules LIMIT 1"):
        for name, points, pattern, reason, tip in SEED_RULES:
            db.execute("INSERT INTO detection_rules (rule_name, pattern, points, reason, tip, is_active) VALUES (?,?,?,?,?,1)",
                       (name, pattern, points, reason, tip))
