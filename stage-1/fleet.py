"""The current fleet, with exposure openings retained across vulnerable scans."""

from dataclasses import dataclass, field
from collections import defaultdict

from contract import Refusal, bounds, fields, found, number, require
from policy import upgrades


def conflict(condition, code):
    if condition:
        raise Refusal(409, code)


@dataclass
class Advisory:
    record: dict

    def __post_init__(self):
        self.ranges = [bounds(interval) for interval in self.record["ranges"]]
        severity = self.record["severity"]
        self.grace = 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180

    def affects(self, version_number):
        return any(lo <= version_number < hi for lo, hi in self.ranges)

    @property
    def exploited(self):
        return self.record["exploited_day"] is not None

    @property
    def weight(self):
        return self.record["severity"] * (10 if self.exploited else 1)


@dataclass
class Package:
    releases: set = field(default_factory=set)
    notices: dict = field(default_factory=dict)
    matches: dict = field(default_factory=dict)
    closable: set | None = None

    def affected_by(self, version):
        if version not in self.matches:
            value = number(version)
            self.matches[version] = frozenset(aid for aid, adv in self.notices.items()
                                              if adv.affects(value))
        return self.matches[version]

    def closes(self, current, target):
        return (target in self.releases and number(target) > number(current)
                and not self.affected_by(current).issubset(self.affected_by(target)))

    def has_upgrade(self, current):
        if self.closable is None:
            # An advisory can be closed unless every newer version retains it.
            # Sweep once per catalogue change, even for many underfilled days.
            self.closable = set()
            retained = set(self.notices)
            for version in sorted(self.releases, key=number, reverse=True):
                affected = self.affected_by(version)
                if not affected.issubset(retained):
                    self.closable.add(version)
                retained.intersection_update(affected)
        return current in self.closable


@dataclass
class Deployment:
    config: dict
    versions: dict = field(default_factory=dict)
    last_scan: int | None = None
    opened: dict = field(default_factory=dict)

    def record(self):
        packages = [{"package": p, "version": v} for p, v in sorted(self.versions.items())]
        return {**self.config, "packages": packages, "last_scan_day": self.last_scan}

    def scan(self, day, versions, catalog):
        # Build the entire next set before replacing the old one. An advisory
        # shared by the two sets keeps its opening even if the version changed.
        self.opened = {aid: self.opened.get(aid, day)
                       for p, v in versions.items() for aid in catalog[p].affected_by(v)}
        self.versions = versions
        self.last_scan = day


class Fleet:
    def __init__(self, seed=None):
        self.day = 0
        self.tokens = {}
        self.used = set()
        self.deployments = {}
        self.catalog = defaultdict(Package)
        self.advisories = {}
        self.plans = {}
        self.cached_summary = None
        if seed is not None:
            for role in ("feed", "ops", "scanner"):
                self.tokens[role, None] = seed[role + "_token"]
            for team in seed["teams"]:
                self.tokens["team", team["team_id"]] = team["token"]
            self.used.update(self.tokens.values())
            self.deployments = {d["deployment_id"]: Deployment(d.copy())
                                for d in seed["deployments"]}

    def caller(self, header):
        scheme, _, token = header.partition(" ")
        if scheme.lower() == "bearer":
            for actor, current in self.tokens.items():
                if current == token:
                    return actor
        raise Refusal(401, "unauthenticated")

    def deployment(self, did, team):
        dep = self.deployments.get(did)
        found(dep and (team is None or dep.config["team_id"] == team))
        return dep

    def check_path(self, operation, resource, team=None):
        if operation in ("deployment", "scans", "changes"):
            self.deployment(resource, team)
        if operation in ("advisory", "exploited"):
            found(resource in self.advisories)

    def execute(self, operation, resource, body):
        day = body["day"]
        conflict(day < self.day, "stale_time")
        # Each operation makes all its state checks before changing the fleet.
        result = getattr(self, "post_" + operation)(resource, body)
        self.day = day
        self.cached_summary = None
        return result

    def post_tokens(self, _, body):
        target = (body.get("role", "team"), body.get("team_id"))
        found(target in self.tokens)
        conflict(body["token"] in self.used, "token_taken")
        self.tokens[target] = body["token"]
        self.used.add(body["token"])
        return 200, {"token": {k: v for k, v in body.items() if k != "token"}}

    def post_releases(self, _, body):
        package = self.catalog[body["package"]]
        conflict(body["version"] in package.releases, "already_released")
        package.releases.add(body["version"])
        package.closable = None
        return 201, {"release": body}

    def post_advisories(self, _, body):
        aid, name = body["advisory_id"], body["package"]
        conflict(aid in self.advisories, "already_exists")
        record = body.copy()
        record["published_day"] = record.pop("day")
        record["exploited_day"] = None
        adv = Advisory(record)
        self.advisories[aid] = adv
        self.catalog[name].notices[aid] = adv
        self.catalog[name].matches.clear()
        self.catalog[name].closable = None
        for dep in self.deployments.values():
            if name in dep.versions and adv.affects(number(dep.versions[name])):
                dep.opened[aid] = body["day"]
        return 201, {"advisory": record}

    def post_exploited(self, aid, body):
        adv = self.advisories[aid]
        conflict(adv.exploited, "already_exploited")
        adv.record["exploited_day"] = body["day"]
        return 200, {"advisory": adv.record}

    def post_scans(self, did, body):
        versions = {row["package"]: row["version"] for row in body["packages"]}
        conflict(any(p not in self.catalog or v not in self.catalog[p].releases
                     for p, v in versions.items()), "unknown_release")
        dep = self.deployments[did]
        dep.scan(body["day"], versions, self.catalog)
        return 200, {"deployment": dep.record()}

    def post_changes(self, did, body):
        dep = self.deployments[did]
        for key in ("criticality", "windows"):
            if key in body:
                dep.config[key] = body[key]
        return 200, {"deployment": dep.record()}

    def post_plans(self, _, body):
        day = body["day"]
        conflict(day in self.plans, "already_planned")
        plan = {**body, "upgrades": upgrades(self, day, body["slots"])}
        self.plans[day] = plan
        return 201, {"plan": plan}

    def restore_plan(self, body, result):
        """Validate a historical decision against inventory at the time it was made."""
        day = body["day"]
        require(day >= self.day and day not in self.plans)
        fields(result, "plan")
        plan = result["plan"]
        fields(plan, "day", "slots", "upgrades")
        require(plan["day"] == day and plan["slots"] == body["slots"])
        choices = plan["upgrades"]
        require(isinstance(choices, list) and len(choices) <= body["slots"])
        selected = set()
        for item in choices:
            fields(item, "deployment_id", "package", "version")
            did, name = item["deployment_id"], item["package"]
            dep = self.deployment(did, None)
            require(day % 7 in dep.config["windows"] and name in dep.versions)
            require((did, name) not in selected)
            require(self.catalog[name].closes(dep.versions[name], item["version"]))
            selected.add((did, name))
        if len(choices) < body["slots"]:
            for did, dep in self.deployments.items():
                if day % 7 not in dep.config["windows"]:
                    continue
                for name, current in dep.versions.items():
                    if (did, name) not in selected:
                        require(not self.catalog[name].has_upgrade(current))
        self.day = day
        self.plans[day] = plan

    def exposures(self, team, did, limit, cursor):
        if did is not None:
            self.deployment(did, team)
        rows = []
        for key in [did] if did is not None else sorted(self.deployments):
            dep = self.deployments[key]
            if key < cursor[0] or (team is not None and dep.config["team_id"] != team):
                continue
            for aid in sorted(dep.opened):
                if (key, aid) <= cursor:
                    continue
                if len(rows) == limit:
                    return {"exposures": rows, "has_more": True}
                adv = self.advisories[aid]
                pkg = adv.record["package"]
                opened = dep.opened[aid]
                deadline = opened + adv.grace
                rows.append({"deployment_id": key, "advisory_id": aid, "package": pkg,
                             "version": dep.versions[pkg], "opened_day": opened,
                             "fix_by": deadline, "exploited": adv.exploited,
                             "overdue": self.day > deadline})
        return {"exposures": rows, "has_more": False}

    def summary(self):
        if self.cached_summary is None:
            count = overdue = exploited = risk = 0
            for dep in self.deployments.values():
                count += len(dep.opened)
                for aid, opened in dep.opened.items():
                    adv = self.advisories[aid]
                    late = self.day > opened + adv.grace
                    overdue += late
                    exploited += adv.exploited
                    risk += dep.config["criticality"] * adv.weight * (5 if late else 1)
            self.cached_summary = {"day": self.day, "open_exposures": count,
                                   "overdue": overdue, "exploited_open": exploited, "risk": risk}
        return self.cached_summary
