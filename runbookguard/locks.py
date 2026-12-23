"""Lease locks with fencing tokens. Redis if REDIS_URL is set, otherwise in-process."""
import os
import threading
import time


class MemoryLocks:
    def __init__(self):
        self._held: dict[str, tuple[int, float]] = {}
        self._counter = 0
        self._mu = threading.Lock()

    def acquire(self, key: str, ttl: float = 30) -> int | None:
        with self._mu:
            if key in self._held and self._held[key][1] > time.monotonic():
                return None
            self._counter += 1
            self._held[key] = (self._counter, time.monotonic() + ttl)
            return self._counter

    def renew(self, key: str, token: int, ttl: float = 30) -> bool:
        with self._mu:
            cur = self._held.get(key)
            if not cur or cur[0] != token or cur[1] <= time.monotonic():
                return False
            self._held[key] = (token, time.monotonic() + ttl)
            return True

    def release(self, key: str, token: int) -> None:
        with self._mu:
            if self._held.get(key, (None,))[0] == token:
                del self._held[key]


class RedisLocks:
    _RENEW = "if redis.call('get',KEYS[1])==ARGV[1] then return redis.call('pexpire',KEYS[1],ARGV[2]) end return 0"
    _RELEASE = "if redis.call('get',KEYS[1])==ARGV[1] then return redis.call('del',KEYS[1]) end return 0"

    def __init__(self, url: str):
        import redis
        self.r = redis.Redis.from_url(url)

    def acquire(self, key, ttl=30):
        token = self.r.incr("rg:fence")
        return token if self.r.set(f"rg:lock:{key}", token, nx=True, px=int(ttl * 1000)) else None

    def renew(self, key, token, ttl=30):
        return bool(self.r.eval(self._RENEW, 1, f"rg:lock:{key}", token, int(ttl * 1000)))

    def release(self, key, token):
        self.r.eval(self._RELEASE, 1, f"rg:lock:{key}", token)


def make_locks():
    url = os.getenv("REDIS_URL")
    return RedisLocks(url) if url else MemoryLocks()
