"""Argus audit-log — Python port (zero deps). Hash-chained tamper-evident log."""
from __future__ import annotations
import base64
import hashlib
import hmac
import json

GENESIS = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"


def canonical_json(v) -> str:
    if v is None or not isinstance(v, (dict, list)):
        return json.dumps(v, separators=(",", ":"))
    if isinstance(v, list):
        return "[" + ",".join(canonical_json(x) for x in v) + "]"
    return "{" + ",".join(f"{json.dumps(k)}:{canonical_json(v[k])}" for k in sorted(v)) + "}"


def canonical_message(seq, ts, event, data, prev) -> str:
    return f"{seq}|{ts}|{event}|{canonical_json(data)}|{prev}"


def hash_entry(secret, seq, ts, event, data, prev) -> str:
    msg = canonical_message(seq, ts, event, data, prev).encode()
    return base64.urlsafe_b64encode(hmac.new(secret.encode(), msg, hashlib.sha256).digest()).decode().rstrip("=")


class AuditLog:
    def __init__(self, secret):
        self.secret = secret
        self.entries = []

    def append(self, event, data, ts):
        seq = len(self.entries)
        prev = self.entries[-1]["hash"] if self.entries else GENESIS
        h = hash_entry(self.secret, seq, ts, event, data, prev)
        self.entries.append({"seq": seq, "ts": ts, "event": event, "data": data, "prev": prev, "hash": h})
        return h

    def verify(self) -> int:
        prev = GENESIS
        for i, e in enumerate(self.entries):
            if e["seq"] != i or e["prev"] != prev:
                return i
            if e["hash"] != hash_entry(self.secret, e["seq"], e["ts"], e["event"], e["data"], e["prev"]):
                return i
            prev = e["hash"]
        return -1
