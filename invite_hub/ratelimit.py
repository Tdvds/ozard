from __future__ import annotations

import time
from collections import defaultdict, deque


class RateLimiter:
    """Sliding window per key (the real client IP).

    shortcut: in-process memory, so limits reset on restart and are per-worker; fine for the
    single-container design, move to SQLite if you ever run more than one worker.
    """

    def __init__(self, limit: int, window: float) -> None:
        self.limit = limit
        self.window = window
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def hit(self, key: str, now: float | None = None) -> bool:
        """Record a hit; False means the caller is over the limit."""
        now = time.monotonic() if now is None else now
        q = self._hits[key]
        while q and q[0] <= now - self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True
