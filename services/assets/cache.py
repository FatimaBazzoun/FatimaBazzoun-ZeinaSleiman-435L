"""Bound the lifetime and size of the authorized asset-list response."""

import math
from threading import Lock
from time import monotonic


class AssetListCache:
    def __init__(self, ttl_seconds=30, *, max_bytes=4 * 1024 * 1024, clock=monotonic):
        if not math.isfinite(ttl_seconds) or ttl_seconds < 0:
            raise ValueError("Asset cache lifetime must be finite and nonnegative")
        if max_bytes <= 0:
            raise ValueError("Asset cache byte limit must be positive")
        self.ttl_seconds = ttl_seconds
        self.max_bytes = max_bytes
        self.clock = clock
        self.lock = Lock()
        self.body = None
        self.expires_at = 0

    def get(self, load):
        if not self.ttl_seconds:
            return load(), "MISS"

        # Serialize refresh and invalidation so an old refresh cannot repopulate the cache.
        with self.lock:
            if self.body is not None and self.clock() < self.expires_at:
                return self.body, "HIT"

            self.body = None
            body = load()
            if len(body) <= self.max_bytes:
                self.body = body
                self.expires_at = self.clock() + self.ttl_seconds
            return body, "MISS"

    def invalidate(self):
        with self.lock:
            self.body = None
