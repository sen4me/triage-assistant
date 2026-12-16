"""Кэш результатов enrichment: повторный запрос = 0 API-звонков."""
import sqlite3
import json
import os
import time


class Cache:
    def __init__(self, path: str = "data/cache.db", ttl: int = 7 * 24 * 3600):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.db = sqlite3.connect(path)
        self.ttl = ttl
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS cache "
            "(key TEXT PRIMARY KEY, data TEXT, ts REAL)")

    def get(self, key: str):
        row = self.db.execute(
            "SELECT data, ts FROM cache WHERE key = ?", (key,)).fetchone()
        if row and time.time() - row[1] < self.ttl:
            return json.loads(row[0])
        return None

    def set(self, key: str, value):
        self.db.execute(
            "INSERT OR REPLACE INTO cache (key, data, ts) VALUES (?, ?, ?)",
            (key, json.dumps(value), time.time()))
        self.db.commit()


def cached(cache: Cache, key: str, fn, *args):
    """Обёртка: кэш-hit → отдаём; miss → зовём fn и кладём в кэш."""
    hit = cache.get(key)
    if hit is not None:
        return hit
    val = fn(*args)
    cache.set(key, val)
    return val