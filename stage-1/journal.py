"""Durable, ordered command history. All public calls hold the service lock."""

import base64
import binascii
import hashlib
import json
import sqlite3
import zlib

from contract import Refusal, decode, encode, fields, require, reset, validate
from fleet import Fleet

# Each writing endpoint admits exactly one logical caller, even after rotation.
WRITERS = {"tokens": "ops", "releases": "feed", "advisories": "feed",
           "exploited": "feed", "scans": "scanner", "changes": "ops", "plans": "ops"}
FORMAT = "exposure-v1"


def pack(data):
    return base64.b64encode(zlib.compress(data, 1))


def unpack(record):
    stream = zlib.decompressobj()
    data = stream.decompress(base64.b64decode(record, validate=True))
    require(stream.eof and not stream.unused_data)
    return data


class History:
    def __init__(self, seed=None, original=None):
        self.fleet = Fleet(seed)
        self.retries = {}
        self.records = []
        self.checksum = hashlib.sha256(FORMAT.encode())
        if seed is not None:
            self.append(original if original is not None else pack(encode(seed)))

    def append(self, record):
        self.checksum.update(b"\n")
        self.checksum.update(record)
        self.records.append(record)

    def export(self):
        # Entries are already base64; joining does not require another JSON
        # serialization pass over the entire history.
        records = b",".join(b'"' + record + b'"' for record in self.records)
        return (b'{"format":"' + FORMAT.encode() + b'","sha256":"' +
                self.checksum.hexdigest().encode() + b'","records":[' + records + b']}')

    def decide(self, operation, resource, body):
        try:
            return self.fleet.execute(operation, resource, body)
        except Refusal as error:
            return error.response()

    def run(self, operation, resource, key, body):
        request = encode([operation, resource, key, body])
        identity = (WRITERS[operation], key)
        if identity in self.retries:
            original, status, answer = self.retries[identity]
            if original != request:
                raise Refusal(409, "idempotency_key_reuse")
            return status, answer, None

        status, result = self.decide(operation, resource, body)
        answer = encode(result)
        self.retries[identity] = (request, status, answer)
        record = pack(request + b"\n" + str(status).encode() + b"\n" + answer)
        self.append(record)
        return status, answer, record

    @classmethod
    def restore(cls, records):
        records = iter(records)
        first = next(records, None)
        if first is None:
            return cls()
        seed = decode(unpack(first))
        reset(seed)
        history = cls(seed, first)
        for record in records:
            request, status, answer = unpack(record).split(b"\n")
            operation, resource, key, body = json.loads(request)
            require(operation in WRITERS and isinstance(key, str) and 1 <= len(key) <= 200)
            identity = (WRITERS[operation], key)
            require(identity not in history.retries)
            if operation not in ("exploited", "scans", "changes"):
                require(resource is None)
            history.fleet.check_path(operation, resource)
            validate(operation, body)
            # A chosen plan is a historical decision, with no effect on
            # inventory. Restore its recorded output without reranking.
            if operation == "plans" and status == b"201":
                day = body["day"]
                require(day >= history.fleet.day and day not in history.fleet.plans)
                result = decode(answer)
                fields(result, "plan")
                plan = result["plan"]
                fields(plan, "day", "slots", "upgrades")
                require(plan["day"] == day and plan["slots"] == body["slots"])
                require(isinstance(plan["upgrades"], list) and len(plan["upgrades"]) <= plan["slots"])
                history.fleet.day = day
                history.fleet.plans[day] = plan
            else:
                actual, result = history.decide(operation, resource, body)
                require(actual == int(status))
                require(result == json.loads(answer))
            history.retries[identity] = (request, int(status), answer)
            history.append(record)
        return history

    @classmethod
    def imported(cls, document):
        fields(document, "format", "sha256", "records")
        require(document["format"] == FORMAT and isinstance(document["records"], list))
        require(all(isinstance(item, str) for item in document["records"]))
        records = [item.encode("ascii") for item in document["records"]]
        digest = hashlib.sha256(FORMAT.encode())
        for record in records:
            digest.update(b"\n")
            digest.update(record)
        require(digest.hexdigest() == document["sha256"])
        return cls.restore(records)


class Store:
    def __init__(self, location):
        self.db = sqlite3.connect(location, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode = WAL")
        self.db.execute("PRAGMA synchronous = FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, record BLOB)")
        self.reload()

    def reload(self):
        rows = self.db.execute("SELECT record FROM events ORDER BY seq")
        self.history = History.restore(row[0] for row in rows)

    def replace(self, operation, document):
        if operation == "reset":
            reset(document)
            candidate = History(document)
        else:
            try:
                candidate = History.imported(document)
            except (Refusal, ValueError, TypeError, KeyError, IndexError, zlib.error,
                    binascii.Error, RecursionError):
                raise Refusal(422, "validation_failed") from None
        with self.db:
            self.db.execute("DELETE FROM events")
            self.db.executemany("INSERT INTO events(record) VALUES (?)",
                                ((row,) for row in candidate.records))
        self.history = candidate
        return 204, b""

    def write(self, operation, resource, key, body):
        try:
            status, answer, record = self.history.run(operation, resource, key, body)
            if record is not None:
                with self.db:
                    self.db.execute("INSERT INTO events(record) VALUES (?)", (record,))
            return status, answer
        except Refusal:
            raise
        except Exception:
            # Never let a reader observe memory ahead of durable storage.
            self.reload()
            raise
