"""Durable, ordered command history. All public calls hold the service lock."""

import base64
import binascii
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
import multiprocessing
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
    compressed = base64.b64decode(record, validate=True)
    require(base64.b64encode(compressed) == record)
    data = stream.decompress(compressed)
    require(stream.eof and not stream.unused_data)
    return data


def parse_entry(record):
    request, status, answer = unpack(record).split(b"\n")
    # Exact re-encoding also rules out repeated object keys, which cannot
    # survive a JSON object round trip.
    operation, resource, key, body = json.loads(request)
    require(request == encode([operation, resource, key, body]))
    require(operation in WRITERS and isinstance(key, str) and 1 <= len(key) <= 200)
    if operation not in ("exploited", "scans", "changes"):
        require(resource is None)
    validate(operation, body)
    return operation, resource, key, body, request, status, answer


def parse_batch(batch):
    try:
        return [parse_entry(record) for record in batch]
    except Refusal:
        raise ValueError("invalid record") from None


def entries(records):
    # For large transfers pipeline independent decoding on the second CPU.
    # Keep at most two batches in flight. State checks and all mutations
    # stay on the caller in the exact order of the journal.
    if len(records) < 4096:
        yield from map(parse_entry, records)
        return
    with ProcessPoolExecutor(1, mp_context=multiprocessing.get_context("spawn")) as pool:
        pending = None
        for offset in range(0, len(records), 256):
            future = pool.submit(parse_batch, records[offset:offset + 256])
            if pending is not None:
                yield from pending.result()
            pending = future
        yield from pending.result()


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
        if not records:
            return cls()
        first = records[0]
        seed_data = unpack(first)
        seed = decode(seed_data)
        reset(seed)
        require(encode(seed) == seed_data)
        history = cls(seed, first)
        for index, entry in enumerate(entries(records[1:]), 1):
            operation, resource, key, body, request, status, answer = entry
            identity = (WRITERS[operation], key)
            require(identity not in history.retries)
            history.fleet.check_path(operation, resource)
            # Replay even plan decisions. Comparing the exact wire bytes rejects
            # type coercions, duplicate fields and alternate status spellings.
            actual, result = history.decide(operation, resource, body)
            require(status == str(actual).encode() and answer == encode(result))
            history.retries[identity] = (request, actual, answer)
            history.append(records[index])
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
        self.history = History.restore([row[0] for row in rows])

    @staticmethod
    def candidate(operation, document):
        if operation == "reset":
            reset(document)
            return History(document)
        try:
            return History.imported(document)
        except (Refusal, ValueError, TypeError, KeyError, IndexError, zlib.error,
                binascii.Error, RecursionError):
            raise Refusal(422, "validation_failed") from None

    def replace(self, candidate):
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
