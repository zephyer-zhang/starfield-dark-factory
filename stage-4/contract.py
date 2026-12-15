"""Wire validation. No checks here depend on the current day or inventory."""

import json
import re
from functools import lru_cache

from versions import ECOSYSTEMS, bounds, version_key

ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


class Refusal(Exception):
    def __init__(self, status, code):
        self.status = status
        self.code = code
        super().__init__(code)

    def response(self):
        return self.status, {"error": {"code": self.code, "message": self.code.replace("_", " ")}}


def require(condition):
    if not condition:
        raise Refusal(422, "validation_failed")


def found(condition):
    if not condition:
        raise Refusal(404, "not_found")


def unique_object(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def decode(data):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                          parse_constant=lambda _: require(False))
    except (ValueError, RecursionError):
        raise Refusal(422, "validation_failed") from None


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def fields(obj, *names):
    require(isinstance(obj, dict) and obj.keys() == set(names))


def integer(n, low=0, high=None):
    require(type(n) is int and n >= low and (high is None or n <= high))


def checked(value, pattern):
    require(isinstance(value, str) and pattern.fullmatch(value))


@lru_cache(maxsize=8192)
def validate_release(eco, name, version):
    checked(name, PACKAGE)
    require(version_key(eco, version) is not None)
    return (eco, name), version


def token(value):
    require(isinstance(value, str) and value)
    try:
        value.encode("utf-8")
    except UnicodeError:
        require(False)


def windows(values):
    require(isinstance(values, list) and values)
    for n in values:
        integer(n, 0, 6)
    require(len(values) == len(set(values)))


def reset(body):
    fields(body, "teams", "deployments", "feed_token", "scanner_token", "ops_token")
    require(isinstance(body["teams"], list) and isinstance(body["deployments"], list))
    tokens = [body[k] for k in ("feed_token", "scanner_token", "ops_token")]
    teams = set()
    for team in body["teams"]:
        fields(team, "team_id", "token")
        checked(team["team_id"], ID)
        require(team["team_id"] not in teams)
        teams.add(team["team_id"])
        tokens.append(team["token"])
    for value in tokens:
        token(value)
    require(len(tokens) == len(set(tokens)))
    ids = teams.copy()
    for dep in body["deployments"]:
        fields(dep, "deployment_id", "team_id", "criticality", "windows")
        checked(dep["deployment_id"], ID)
        checked(dep["team_id"], ID)
        require(dep["team_id"] in teams and dep["deployment_id"] not in ids)
        ids.add(dep["deployment_id"])
        integer(dep["criticality"], 1, 5)
        windows(dep["windows"])


def package_id(item):
    return item.get("ecosystem", "plain"), item["package"]


def package_fields(item, legacy, *names):
    require(isinstance(item, dict))
    if not legacy and "ecosystem" in item:
        fields(item, "ecosystem", "package", *names)
        require(item["ecosystem"] in ECOSYSTEMS)
        return item["ecosystem"]
    fields(item, "package", *names)
    return "plain"


def validate_range(eco, interval):
    fields(interval, "introduced", "fixed")
    for endpoint in interval.values():
        if endpoint is not None:
            require(isinstance(endpoint, str) and version_key(eco, endpoint) is not None)
    lo, hi = bounds(eco, interval)
    require(lo < hi)


def validate_ranges(eco, ranges):
    require(isinstance(ranges, list) and 1 <= len(ranges) <= 10)
    for interval in ranges:
        validate_range(eco, interval)


def validate(operation, body, generation=4, advisory_eco=None):
    """Return the validated command, leaving the original wire body intact."""
    legacy = generation == 1
    require(isinstance(body, dict))
    integer(body.get("day"))
    if operation == "tokens":
        if "role" in body:
            fields(body, "day", "role", "token")
            require(body["role"] in ("feed", "scanner"))
        else:
            fields(body, "day", "team_id", "token")
            checked(body["team_id"], ID)
        token(body["token"])
    elif operation in ("releases", "yanks"):
        if generation >= 3 and operation == "releases" and "requires" in body:
            eco = package_fields(body, legacy, "day", "version", "requires")
            requirements = body["requires"]
            require(isinstance(requirements, list) and len(requirements) <= 10)
            seen = set()
            for item in requirements:
                fields(item, "package", "range")
                name = item["package"]
                checked(name, PACKAGE)
                require(name != body["package"] and name not in seen)
                seen.add(name)
                validate_range(eco, item["range"])
        else:
            eco = package_fields(body, legacy, "day", "version")
        require(isinstance(body["package"], str) and isinstance(body["version"], str))
        validate_release(eco, body["package"], body["version"])
    elif operation == "advisories":
        eco = package_fields(body, legacy, "day", "advisory_id", "ranges", "severity", "likelihood")
        checked(body["advisory_id"], ID)
        checked(body["package"], PACKAGE)
        integer(body["severity"], 0, 100)
        integer(body["likelihood"], 0, 1000)
        validate_ranges(eco, body["ranges"])
    elif generation >= 4 and operation == "amendments":
        require(2 <= len(body) and body.keys() <= {"day", "ranges", "severity"})
        if "severity" in body:
            integer(body["severity"], 0, 100)
        # Batch decoding defers ecosystem-dependent checks to ordered replay.
        if "ranges" in body and advisory_eco is not None:
            validate_ranges(advisory_eco, body["ranges"])
    elif generation >= 4 and operation == "withdrawal":
        fields(body, "day")
    elif operation == "exploited":
        if generation >= 4 and "since" in body:
            fields(body, "day", "since")
            integer(body["since"], 0, body["day"])
        else:
            fields(body, "day")
    elif generation >= 4 and operation == "acceptances":
        fields(body, "day", "deployment_id", "advisory_id", "until")
        checked(body["deployment_id"], ID)
        checked(body["advisory_id"], ID)
        integer(body["until"], body["day"])
    elif operation == "scans":
        fields(body, "day", "packages")
        require(isinstance(body["packages"], list))
        versions = {}
        for item in body["packages"]:
            require(isinstance(item, dict))
            if "ecosystem" in item:
                eco = item["ecosystem"]
                require(not legacy and len(item) == 3 and eco in ECOSYSTEMS)
            else:
                eco = "plain"
                require(len(item) == 2)
            name, version = item.get("package"), item.get("version")
            require(isinstance(name, str) and isinstance(version, str))
            identity, text = validate_release(eco, name, version)
            require(identity not in versions)
            versions[identity] = text
        return {"day": body["day"], "versions": versions}
    elif operation == "freezes":
        fields(body, "deployment_id", "day", "from", "until")
        checked(body["deployment_id"], ID)
        integer(body["from"], body["day"])
        integer(body["until"], body["from"])
    elif operation == "changes":
        require(2 <= len(body) and body.keys() <= {"criticality", "windows", "day"})
        if "criticality" in body:
            integer(body["criticality"], 1, 5)
        if "windows" in body:
            windows(body["windows"])
    elif operation == "plans":
        fields(body, "day", "slots")
        integer(body["slots"], 0, 1000)
    else:
        require(False)
    return body


def query_day(values, lower, upper):
    require(len(values) == 1)
    checked(values[0], re.compile("[0-9]+"))
    digits = values[0].lstrip("0") or "0"
    require(len(digits) <= len(str(upper)))
    day = int(digits)
    require(lower <= day <= upper)
    return day


def as_of(params, fleet):
    if "as_of" not in params:
        return fleet.day
    return query_day(params["as_of"], fleet.floor, fleet.day)


def read_days(params, fleet):
    day = as_of(params, fleet)
    if "known" not in params:
        return day, fleet.day
    require("as_of" in params)
    return day, query_day(params["known"], max(day, fleet.knowledge_floor), fleet.day)


def exposure_query(params):
    require(all(len(vals) == 1 for key, vals in params.items() if key not in ("as_of", "known")))
    dep = params.get("deployment_id", [None])[0]
    limit = params.get("limit", ["100"])[0]
    checked(limit, re.compile("[0-9]+"))
    digits = limit.lstrip("0")
    require(1 <= len(digits) <= 3 and int(digits) <= 500)
    cursor = ("", "")
    if "after" in params:
        cursor = tuple(params["after"][0].split("/"))
        require(len(cursor) == 2)
        for value in cursor:
            checked(value, ID)
    eco = params.get("ecosystem", [None])[0]
    require(eco is None or eco in ECOSYSTEMS)
    return dep, int(digits), cursor, eco
