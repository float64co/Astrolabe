"""SQLite: a response cache plus saved zone transfers for later review."""

import json
import os
import sqlite3
import time
from pathlib import Path


def default_path():
    base = os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share"
    return Path(base) / "astrolabe" / "astrolabe.db"


class Store:
    def __init__(self, path=None, refresh=False):
        path = str(path or default_path())
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.refresh = refresh
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, at REAL, body TEXT);
            CREATE TABLE IF NOT EXISTS zones (
                id INTEGER PRIMARY KEY, at REAL, zone TEXT, server TEXT, records TEXT);
        """)

    def cached(self, key, fetch, ttl=86400):
        row = self.db.execute("SELECT at, body FROM cache WHERE key = ?", (key,)).fetchone()
        if row and not self.refresh and time.time() - row[0] < ttl:
            return json.loads(row[1])
        value = fetch()  # errors propagate and are never cached
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO cache VALUES (?, ?, ?)",
                            (key, time.time(), json.dumps(value)))
        return value

    def save_zone(self, zone, server, records):
        with self.db:
            cur = self.db.execute(
                "INSERT INTO zones (at, zone, server, records) VALUES (?, ?, ?, ?)",
                (time.time(), zone, server, json.dumps(records)))
        return cur.lastrowid

    def zones(self):
        rows = self.db.execute("SELECT id, at, zone, server, records FROM zones ORDER BY id DESC")
        return [{"id": i, "at": at, "zone": z, "server": s, "count": len(json.loads(r))}
                for i, at, z, s, r in rows]

    def zone(self, zone_id):
        row = self.db.execute(
            "SELECT at, zone, server, records FROM zones WHERE id = ?", (zone_id,)).fetchone()
        if not row:
            raise KeyError(f"no saved transfer #{zone_id}")
        return {"id": zone_id, "at": row[0], "zone": row[1], "server": row[2],
                "records": json.loads(row[3])}
