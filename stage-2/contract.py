"""Wire validation. No checks here depend on the current day or inventory."""

import json
import re
from functools import lru_cache
from urllib.parse import parse_qs

ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
COMPONENT = r"(?:0|[1-9][0-9]{0,8})"
VERSION = re.compile(rf"{COMPONENT}\.{COMPONENT}\.{COMPONENT}")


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
def validate_release(name, version):
    checked(name, PACKAGE)
    checked(version, VERSION)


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


@lru_cache(maxsize=32768)
def number(version):
    major, minor, patch = map(int, version.split("."))
    return (major * 10**9 + minor) * 10**9 + patch


def bounds(interval):
    lo, hi = interval["introduced"], interval["fixed"]
    return (0 if lo is None else number(lo), 10**27 if hi is None else number(hi))


def validate(operation, body):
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
    elif operation == "releases":
        fields(body, "day", "package", "version")
        checked(body["package"], PACKAGE)
        checked(body["version"], VERSION)
    elif operation == "advisories":
        fields(body, "day", "package", "advisory_id", "ranges", "severity", "likelihood")
        checked(body["advisory_id"], ID)
        checked(body["package"], PACKAGE)
        integer(body["severity"], 0, 100)
        integer(body["likelihood"], 0, 1000)
        ranges = body["ranges"]
        require(isinstance(ranges, list) and 1 <= len(ranges) <= 10)
        for interval in ranges:
            fields(interval, "introduced", "fixed")
            for endpoint in interval.values():
                if endpoint is not None:
                    checked(endpoint, VERSION)
            lo, hi = bounds(interval)
            # [null, 0.0.0) is a valid empty range.
            require(interval["introduced"] is None or lo < hi)
    elif operation == "exploited":
        fields(body, "day")
    elif operation == "scans":
        fields(body, "day", "packages")
        require(isinstance(body["packages"], list))
        seen = set()
        for item in body["packages"]:
            require(isinstance(item, dict) and len(item) == 2)
            name, version = item.get("package"), item.get("version")
            require(isinstance(name, str) and isinstance(version, str) and name not in seen)
            validate_release(name, version)
            seen.add(name)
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


def exposure_query(query):
    params = parse_qs(query, keep_blank_values=True)
    require(all(len(vals) == 1 for vals in params.values()))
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
    return dep, int(digits), cursor
