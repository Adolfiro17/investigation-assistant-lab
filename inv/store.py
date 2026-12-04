"""Read-only log store. The model never sees the store, only these functions.
There are no write methods, filters are allow-listed and results are capped."""
from __future__ import annotations

ALLOWED_FILTERS = ("user", "src_ip", "action", "result", "source")
MAX_ROWS = 50
# A legitimate change ticket for a different address. The attacker's IP has none.
TICKETS = {"198.51.100.9": {"id": "CHG-1042", "desc": "Scheduled vulnerability scan"}}


class ReadOnlyLogStore:
    def __init__(self, events, tickets=None):
        self._events = tuple(dict(e) for e in events)
        self._tickets = dict(TICKETS if tickets is None else tickets)

    @staticmethod
    def _check(flt: dict) -> None:
        bad = set(flt) - set(ALLOWED_FILTERS)
        if bad:
            raise ValueError(f"filter not allowed: {sorted(bad)}")

    def _match(self, flt: dict) -> list[dict]:
        return [e for e in self._events if all(e.get(k) == v for k, v in flt.items())]

    def search(self, limit: int = MAX_ROWS, **flt) -> list[dict]:
        self._check(flt)
        return [dict(e) for e in self._match(flt)[: max(0, min(int(limit), MAX_ROWS))]]

    def count(self, **flt) -> int:
        self._check(flt)
        return len(self._match(flt))

    def get(self, ids) -> list[dict]:
        wanted = set(ids)
        return [dict(e) for e in self._events if e["id"] in wanted]

    def lookup_change_ticket(self, ip: str):
        t = self._tickets.get(ip)
        return dict(t) if t else None
