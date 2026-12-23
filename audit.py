"""Append-only audit log in SQLite. Each row hashes the previous one, so edits are detectable."""
import hashlib
import json
import sqlite3
import threading
import time


class AuditLog:
    def __init__(self, path=":memory:"):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("CREATE TABLE IF NOT EXISTS audit (seq INTEGER PRIMARY KEY, ts REAL, incident TEXT,"
                        " trace TEXT, stage TEXT, message TEXT, data TEXT, hash TEXT)")
        self.mu = threading.Lock()

    @staticmethod
    def _hash(prev, *fields):
        return hashlib.sha256(json.dumps([prev, *fields]).encode()).hexdigest()

    def append(self, incident, trace, stage, message, data):
        with self.mu, self.db:
            prev = self.db.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            fields = (time.time(), incident, trace, stage, message, json.dumps(data))
            self.db.execute("INSERT INTO audit (ts,incident,trace,stage,message,data,hash) VALUES (?,?,?,?,?,?,?)",
                            (*fields, self._hash(prev[0] if prev else "", *fields)))

    def events(self, incident, after=0):
        with self.mu:
            rows = self.db.execute("SELECT seq,ts,stage,message,data FROM audit WHERE incident=? AND seq>?"
                                   " ORDER BY seq", (incident, after)).fetchall()
        return [dict(seq=r[0], ts=r[1], stage=r[2], message=r[3], data=json.loads(r[4])) for r in rows]

    def verify_chain(self) -> bool:
        with self.mu:
            rows = self.db.execute("SELECT ts,incident,trace,stage,message,data,hash FROM audit ORDER BY seq").fetchall()
        prev = ""
        for *fields, h in rows:
            if self._hash(prev, *fields) != h:
                return False
            prev = h
        return True
