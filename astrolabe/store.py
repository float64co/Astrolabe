"""SQLite: a response cache plus saved zone transfers for later review."""

import copy
import json
import os
import sqlite3
import threading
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
        # pages load in background threads, so every use of db takes the lock
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS cache (key TEXT PRIMARY KEY, at REAL, body TEXT);
            CREATE TABLE IF NOT EXISTS zones (
                id INTEGER PRIMARY KEY, at REAL, zone TEXT, server TEXT, records TEXT);
        """)

    def fresh(self):
        """A view of this store that ignores cached responses."""
        other = copy.copy(self)
        other.refresh = True
        return other

    def _query(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def cached(self, key, fetch, ttl=86400):
        rows = self._query("SELECT at, body FROM cache WHERE key = ?", (key,))
        row = rows[0] if rows else None
        if row and not self.refresh and time.time() - row[0] < ttl:
            return json.loads(row[1])
        value = fetch()  # errors propagate and are never cached
        with self.lock, self.db:
            self.db.execute("INSERT OR REPLACE INTO cache VALUES (?, ?, ?)",
                            (key, time.time(), json.dumps(value)))
        return value

    def save_zone(self, zone, server, records):
        with self.lock, self.db:
            cur = self.db.execute(
                "INSERT INTO zones (at, zone, server, records) VALUES (?, ?, ?, ?)",
                (time.time(), zone, server, json.dumps(records)))
        return cur.lastrowid

    def zones(self):
        rows = self._query("SELECT id, at, zone, server, records FROM zones ORDER BY id DESC")
        return [{"id": i, "at": at, "zone": z, "server": s, "count": len(json.loads(r))}
                for i, at, z, s, r in rows]

    def zone(self, zone_id):
        rows = self._query("SELECT at, zone, server, records FROM zones WHERE id = ?", (zone_id,))
        row = rows[0] if rows else None
        if not row:
            raise KeyError(f"no saved transfer #{zone_id}")
        return {"id": zone_id, "at": row[0], "zone": row[1], "server": row[2],
                "records": json.loads(row[3])}
