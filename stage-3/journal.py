"""Durable, ordered command history. All public calls hold the service lock."""

import base64
import binascii
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
import hashlib
import json
import multiprocessing
import sqlite3
import zlib

from contract import Refusal, decode, encode, fields, require, reset, validate
from fleet import Fleet

LEGACY_WRITERS = {"tokens": "ops", "releases": "feed", "advisories": "feed",
                  "exploited": "feed", "scans": "scanner", "changes": "ops", "plans": "ops"}
WRITERS = {operation: (role,) for operation, role in LEGACY_WRITERS.items()}
WRITERS.update(yanks=("feed",), freezes=("ops", "team"))
LEGACY = "exposure-v1"
PREVIOUS = "exposure-v2"
FORMAT = "exposure-v3"
# This ordered boundary survives SQLite recovery and subsequent transfers.
# Compute the earliest readable day from replay, never from a supplied date.
MIGRATION = base64.b64encode(b"end of exposure-v2 history")


@lru_cache(maxsize=32768)
def row_bytes(legacy, ecosystem, package, version, deployment_id):
    row = {"package": package, "version": version}
    if not legacy:
        row["ecosystem"] = ecosystem
    if deployment_id is not None:
        row["deployment_id"] = deployment_id
    return encode(row)


def deployment_shell(dep):
    return encode({"deployment": {**dep.config, "last_scan_day": dep.last_scan, "packages": []}})


def inventory_bytes(versions, legacy):
    rows = [row_bytes(legacy, name[0], name[1], versions[name], None)
            for name in sorted(versions)]
    return b"[" + b",".join(rows) + b"]"


def response_bytes(result, generation=3):
    """Serialize repeated inventory and upgrade rows once across the history."""
    legacy = generation == 1
    if generation < 3 and "release" in result:
        result = {"release": {k: v for k, v in result["release"].items() if k != "requires"}}
    if "deployment" in result:
        dep = result["deployment"]
        # The only other array here, deployment windows, is non-empty.
        return deployment_shell(dep).replace(b"[]", inventory_bytes(dep.versions, legacy), 1)
    if "plan" in result:
        value = result["plan"]
        shell = encode({"plan": {**value, "upgrades": []}})
        rows = [row_bytes(legacy, row["ecosystem"], row["package"], row["version"],
                          row["deployment_id"]) for row in value["upgrades"]]
        return shell.replace(b"[]", b"[" + b",".join(rows) + b"]", 1)
    if legacy:
        for kind in ("release", "advisory"):
            if kind in result:
                return encode({kind: {k: v for k, v in result[kind].items() if k != "ecosystem"}})
    return encode(result)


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
    if record == MIGRATION:
        return None
    parts = unpack(record).split(b"\n")
    generation = len(parts) - 2
    if generation == 1:
        request, status, answer = parts
    elif generation == 2:
        caller, request, status, answer = parts
    else:
        marker, caller, request, status, answer = parts
        require(marker == b"3")
    # Exact re-encoding also rules out repeated object keys, which cannot
    # survive a JSON object round trip.
    operation, resource, key, body = json.loads(request)
    require(request == encode([operation, resource, key, body]))
    require(operation in WRITERS and isinstance(key, str) and 1 <= len(key) <= 200)
    if generation == 1:
        actor = (LEGACY_WRITERS[operation], None)
    else:
        role, team = json.loads(caller)
        require(caller == encode([role, team]) and role in WRITERS[operation])
        require(isinstance(team, str) if role == "team" else team is None)
        actor = (role, team)
    if operation not in ("exploited", "scans", "changes"):
        require(resource is None)
    command = validate(operation, body, generation)
    # A successful scan must echo the complete sorted request inventory.
    # Check that part here, leaving the ordered replay to check the status
    # and all fields dependent on previous writes.
    if operation == "scans" and status == b"200":
        inventory = b'"packages":' + inventory_bytes(command["versions"], generation == 1)
        require(inventory in answer)
        answer = answer.replace(inventory, b'"packages":[]', 1)
    # Only compact commands and answer fingerprints need to cross the process
    # boundary. The original bytes remain in the ordered compressed records.
    return generation, actor, operation, resource, key, command, status, hashlib.sha256(answer).digest()


def parse_batch(batch):
    try:
        return [parse_entry(record) for record in batch]
    except Refusal:
        raise ValueError("invalid record") from None


def entries(records):
    # For large transfers pipeline independent decoding on the second CPU.
    # Keep a short queue to absorb bursts of plan evaluation on the caller.
    # State checks and mutations stay in the exact order of the journal.
    if len(records) < 4096:
        yield from map(parse_entry, records)
        return
    with ProcessPoolExecutor(1, mp_context=multiprocessing.get_context("spawn")) as pool:
        pending = deque()
        for offset in range(0, len(records), 256):
            pending.append(pool.submit(parse_batch, records[offset:offset + 256]))
            if len(pending) == 8:
                yield from pending.popleft().result()
        for future in pending:
            yield from future.result()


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
        header = (b'{"format":"' + FORMAT.encode() + b'","sha256":"' +
                  self.checksum.hexdigest().encode() + b'","records":[')
        if not self.records:
            return header + b']}'
        return b"".join((header, b'"', b'","'.join(self.records), b'"]}'))

    def decide(self, actor, operation, resource, body):
        try:
            return self.fleet.execute(actor, operation, resource, body)
        except Refusal as error:
            return error.response()

    def run(self, actor, operation, resource, key, body):
        command = validate(operation, body)
        request = encode([operation, resource, key, body])
        identity = (actor, key)
        if identity in self.retries:
            original, status, answer = unpack(self.retries[identity]).split(b"\n")[-3:]
            if original != request:
                raise Refusal(409, "idempotency_key_reuse")
            return int(status), answer, None

        status, result = self.decide(actor, operation, resource, command)
        answer = response_bytes(result)
        record = pack(b"\n".join((b"3", encode(actor), request, str(status).encode(), answer)))
        self.retries[identity] = record
        self.append(record)
        return status, answer, record

    @classmethod
    def restore(cls, records, source=FORMAT):
        if not records:
            return cls()
        first = records[0]
        seed_data = unpack(first)
        seed = decode(seed_data)
        reset(seed)
        require(encode(seed) == seed_data)
        history = cls(seed, first)
        # An imported Stage 2 journal may itself start with Stage 1 records.
        # Direct Stage 1 transfers have no floor and keep the full timeline.
        if source == PREVIOUS:
            records = [*records, MIGRATION]
        boundary = records.index(MIGRATION) if MIGRATION in records else None
        history.fleet.retain_history = boundary is None
        minimum = 1
        for index, entry in enumerate(entries(records[1:]), 1):
            if entry is None:
                require(source != LEGACY and index == boundary)
                fleet = history.fleet
                fleet.floor = fleet.day
                fleet.retain_history = True
                for dep in fleet.deployments.values():
                    dep.save(fleet.floor)
                history.append(MIGRATION)
                minimum = 3
                continue
            generation, actor, operation, resource, key, command, status, fingerprint = entry
            require(generation >= minimum)
            if generation == 2:
                require(boundary is not None and index < boundary)
            if generation == 3:
                require(source == FORMAT and (boundary is None or index > boundary))
            minimum = generation
            require(actor in history.fleet.tokens)
            identity = (actor, key)
            require(identity not in history.retries)
            history.fleet.check_path(operation, resource)
            # Replay even plan decisions. Comparing the exact wire bytes rejects
            # type coercions, duplicate fields and alternate status spellings.
            actual, result = history.decide(actor, operation, resource, command)
            require(status == str(actual).encode())
            if operation == "scans" and actual == 200:
                answer = deployment_shell(result["deployment"])
            else:
                answer = response_bytes(result, generation)
            require(fingerprint == hashlib.sha256(answer).digest())
            history.retries[identity] = records[index]
            history.append(records[index])
        return history

    @classmethod
    def imported(cls, document):
        fields(document, "format", "sha256", "records")
        source = document["format"]
        require(source in (FORMAT, PREVIOUS, LEGACY) and isinstance(document["records"], list))
        require(all(isinstance(item, str) for item in document["records"]))
        records = [item.encode("ascii") for item in document["records"]]
        digest = hashlib.sha256(source.encode())
        for record in records:
            digest.update(b"\n")
            digest.update(record)
        require(digest.hexdigest() == document["sha256"])
        return cls.restore(records, source)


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

    def write(self, actor, operation, resource, key, body):
        try:
            status, answer, record = self.history.run(actor, operation, resource, key, body)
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
