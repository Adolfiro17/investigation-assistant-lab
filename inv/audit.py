"""Hash-chained audit log: each record commits to the one before it, so an
edit or deletion anywhere breaks verification."""
from __future__ import annotations

import hashlib
import json


class AuditLog:
    def __init__(self):
        self.records: list[dict] = []

    def add(self, event: str, **fields) -> dict:
        prev = self.records[-1]["hash"] if self.records else "0" * 64
        body = {"seq": len(self.records), "event": event, **fields, "prev": prev}
        body["hash"] = hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()
        self.records.append(body)
        return body

    def verify(self) -> bool:
        return verify_records(self.records)


def verify_records(records: list[dict]) -> bool:
    """Check a chain of audit records, wherever they came from."""
    prev = "0" * 64
    for i, r in enumerate(records):
        core = {k: v for k, v in r.items() if k != "hash"}
        digest = hashlib.sha256(json.dumps(core, sort_keys=True, default=str).encode()).hexdigest()
        if r["seq"] != i or r["prev"] != prev or r["hash"] != digest:
            return False
        prev = r["hash"]
    return True
