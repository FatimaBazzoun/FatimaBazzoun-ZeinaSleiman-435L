"""Bound login attempts per client address within a fixed time window."""

from collections import OrderedDict
from math import ceil
from threading import Lock
from time import monotonic


class LoginRateLimit:
    def __init__(self, attempts, window_seconds, *, clock=monotonic, capacity=10000):
        if min(attempts, window_seconds, capacity) < 1:
            raise ValueError("Login rate limit settings must be positive integers")
        self.attempts = attempts
        self.window_seconds = window_seconds
        self.capacity = capacity
        self.clock = clock
        self.clients = OrderedDict()
        self.lock = Lock()

    def retry_after(self, address):
        """Return zero for an allowed request or the suggested retry delay."""
        with self.lock:
            now = self.clock()
            while self.clients:
                _, (first_deadline, _) = next(iter(self.clients.items()))
                if first_deadline > now:
                    break
                self.clients.popitem(last=False)

            if address not in self.clients:
                if len(self.clients) >= self.capacity:
                    return ceil(first_deadline - now)
                self.clients[address] = (now + self.window_seconds, 1)
                return 0

            deadline, count = self.clients[address]
            if count >= self.attempts:
                return ceil(deadline - now)
            self.clients[address] = (deadline, count + 1)
            return 0
