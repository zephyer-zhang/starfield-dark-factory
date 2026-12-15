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

from contract import (Refusal, decode, encode, fields, integer, require, reset, validate,
                      validate_release)
from versions import ECOSYSTEMS
from fleet import Fleet

LEGACY_WRITERS = {"tokens": "ops", "releases": "feed", "advisories": "feed",
                  "exploited": "feed", "scans": "scanner", "changes": "ops", "plans": "ops"}
WRITERS = {operation: (role,) for operation, role in LEGACY_WRITERS.items()}
WRITERS.update(yanks=("feed",), freezes=("ops", "team"), amendments=("feed",),
               withdrawal=("feed",), acceptances=("ops", "team"))
LEGACY = "exposure-v1"
PREVIOUS = "exposure-v2"
THIRD = "exposure-v3"
FORMAT = "exposure-v4"
# This ordered boundary survives SQLite recovery and subsequent transfers.
# Compute the earliest readable day from replay, never from a supplied date.
MIGRATION = base64.b64encode(b"end of exposure-v2 history")
KNOWLEDGE = base64.b64encode(b"end of exposure-v3 history")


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


def scan_request(resource, key, body):
    # None of the three grammars admits '/'. An empty first field denotes
    # omitted ecosystem, distinct from explicit plain for retry identity.
    rows = ["/".join((p.get("ecosystem", ""), p["package"], p["version"]))
            for p in body["packages"]]
    return encode(["scans", resource, key, [body["day"], rows]])


@lru_cache(maxsize=32768)
def scan_item(text):
    require(isinstance(text, str))
    eco, name, version = text.split("/")
    require(not eco or eco in ECOSYSTEMS)
    return validate_release(eco or "plain", name, version)


def scan_command(body):
    require(isinstance(body, list) and len(body) == 2)
    day, rows = body
    integer(day)
    require(isinstance(rows, list))
    versions = dict(map(scan_item, rows))
    require(len(versions) == len(rows))
    return {"day": day, "versions": versions}


def response_bytes(result, generation=4):
    """Serialize repeated inventory and upgrade rows once across the history."""
    legacy = generation == 1
    if generation < 4 and "advisory" in result:
        result = {"advisory": {k: v for k, v in result["advisory"].items()
                               if k not in ("amended_day", "withdrawn_day")}}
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
    if record in (MIGRATION, KNOWLEDGE):
        return record
    parts = unpack(record).split(b"\n")
    generation = len(parts) - 2
    compact = False
    if generation == 1:
        request, status, answer = parts
    elif generation == 2:
        caller, request, status, answer = parts
    else:
        marker, caller, request, status, answer = parts
        require(marker in (b"3", b"4", b"4s"))
        compact = marker == b"4s"
        generation = 4 if compact else int(marker)
    # Exact re-encoding also rules out repeated object keys, which cannot
    # survive a JSON object round trip.
    operation, resource, key, body = json.loads(request)
    require(operation in WRITERS and isinstance(key, str) and 1 <= len(key) <= 200)
    if generation == 1:
        actor = (LEGACY_WRITERS[operation], None)
    else:
        role, team = json.loads(caller)
        require(caller == encode([role, team]) and role in WRITERS[operation])
        require(isinstance(team, str) if role == "team" else team is None)
        actor = (role, team)
    if operation not in ("exploited", "scans", "changes", "amendments", "withdrawal"):
        require(resource is None)
    require(request == encode([operation, resource, key, body]))
    if compact:
        require(operation == "scans" and status == b"200")
    if generation == 4 and operation == "scans":
        command = scan_command(body)
    else:
        command = validate(operation, body, generation)
        if operation == "scans" and status == b"200":
            # Older responses always echo the request's inventory.
            inventory = b'"packages":' + inventory_bytes(command["versions"], generation == 1)
            require(inventory in answer)
            compact = True
            answer = answer.replace(inventory, b'"packages":[]', 1)
    # Only compact commands and answer fingerprints need to cross the process
    # boundary. The original bytes remain in the ordered compressed records.
    return (generation, actor, operation, resource, key, command, status,
            compact, hashlib.sha256(answer).digest())


def parse_batch(batch):
    try:
        return [parse_entry(record) for record in batch]
    except Refusal:
        raise ValueError("invalid record") from None


def entries(records):
    # Compact scan records decode directly into shared, interned tuples.
    # Older journals contain full duplicate inventories and benefit from
    # pipelining independent validation on the second CPU.
    boundary = max((i for i, row in enumerate(records) if row in (MIGRATION, KNOWLEDGE)),
                   default=-1)
    if boundary < 4096:
        yield from map(parse_entry, records)
        return
    yield from legacy_entries(records[:boundary])
    yield from map(parse_entry, records[boundary:])


def legacy_entries(records):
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

    def decide(self, actor, operation, resource, body, generation=4):
        try:
            return self.fleet.execute(actor, operation, resource, body, generation)
        except Refusal as error:
            return error.response()

    def run(self, actor, operation, resource, key, body):
        eco = self.fleet.advisories[resource].package[0] if operation == "amendments" else None
        command = validate(operation, body, advisory_eco=eco)
        identity = (actor, key)
        if identity in self.retries:
            parts = unpack(self.retries[identity]).split(b"\n")
            original, status, answer = parts[-3:]
            modern = len(parts) == 5 and parts[0] in (b"4", b"4s")
            expected = (scan_request(resource, key, body) if modern and operation == "scans"
                        else encode([operation, resource, key, body]))
            if original != expected:
                raise Refusal(409, "idempotency_key_reuse")
            if modern and parts[0] == b"4s":
                answer = answer.replace(b"[]", inventory_bytes(command["versions"], False), 1)
            return int(status), answer, None

        request = (scan_request(resource, key, body) if operation == "scans"
                   else encode([operation, resource, key, body]))
        status, result = self.decide(actor, operation, resource, command)
        # Record the inventory once when the response echoes the command.
        # A superseded late scan keeps its complete original answer instead.
        if operation == "scans" and status == 200 and result["deployment"].last_scan == body["day"]:
            marker = b"4s"
            saved = deployment_shell(result["deployment"])
            answer = saved.replace(b"[]", inventory_bytes(command["versions"], False), 1)
        else:
            marker = b"4"
            saved = answer = response_bytes(result)
        record = pack(b"\n".join((marker, encode(actor), request, str(status).encode(), saved)))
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
        # Older formats do not contain their own end marker. Preserve both
        # boundaries independently, including when no writes followed import.
        if source == PREVIOUS:
            records = [*records, MIGRATION]
        elif source == THIRD:
            records = [*records, KNOWLEDGE]
        second = records.index(MIGRATION) if MIGRATION in records else None
        third = records.index(KNOWLEDGE) if KNOWLEDGE in records else None
        require(second is None or source != LEGACY)
        require(third is None or source in (THIRD, FORMAT))
        require(second is None or third is None or second < third)
        minimum = 1
        for index, entry in enumerate(entries(records[1:]), 1):
            if entry == MIGRATION:
                require(index == second)
                history.fleet.floor = history.fleet.day
                history.append(entry)
                minimum = 3
                continue
            if entry == KNOWLEDGE:
                require(index == third)
                history.fleet.knowledge_floor = history.fleet.day
                history.append(entry)
                minimum = 4
                continue
            generation, actor, operation, resource, key, command, status, compact, fingerprint = entry
            require(generation >= minimum)
            if generation == 2:
                require(second is not None and index < second)
            elif generation == 3:
                require(third is not None and index < third and (second is None or index > second))
            elif generation == 4:
                require(source == FORMAT and (second is None or index > second)
                        and (third is None or index > third))
            minimum = generation
            require(actor in history.fleet.tokens)
            identity = (actor, key)
            require(identity not in history.retries)
            history.fleet.check_path(operation, resource)
            if operation == "amendments":
                validate(operation, command, generation, history.fleet.advisories[resource].package[0])
            # Replay even plan decisions. Comparing the exact wire bytes rejects
            # type coercions, duplicate fields and alternate status spellings.
            actual, result = history.decide(actor, operation, resource, command, generation)
            require(status == str(actual).encode())
            if operation == "scans" and actual == 200:
                require(compact == (result["deployment"].last_scan == command["day"]))
            if compact:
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
        require(source in (FORMAT, THIRD, PREVIOUS, LEGACY) and isinstance(document["records"], list))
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
