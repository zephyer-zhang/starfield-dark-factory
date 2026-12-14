"""The current fleet, with exposure openings retained across vulnerable scans."""

from dataclasses import dataclass, field
from collections import defaultdict
from operator import itemgetter
from typing import NamedTuple

from contract import Refusal, bounds, found, number
from policy import Targets, upgrades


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


@dataclass(eq=False)
class Profile:
    """Ordered advisory ids shared by versions with identical exposure sets."""
    ids: tuple
    grace: tuple
    projections: dict = field(default_factory=dict)
    day: int | None = None
    fresh: tuple = ()

    def transition(self, previous, day):
        if self.day != day:
            self.fresh = tuple(day + grace for grace in self.grace)
            self.day = day
        if not previous:
            return self.fresh

        # Project retained deadlines from the old profile. New exposures
        # select their deadlines from today's fresh dates instead.
        prior, dates = previous
        select = self.projections.get(prior)
        if select is None:
            if len(self.projections) >= 128:
                self.projections.clear()
            positions = {aid: i for i, aid in enumerate(prior.ids)}
            indices = [positions.get(aid, len(dates) + i) for i, aid in enumerate(self.ids)]
            select = self.projections[prior] = itemgetter(*indices)
        result = select(dates + self.fresh)
        return (result,) if len(self.ids) == 1 else result


class ExposureGroup(NamedTuple):
    profile: Profile
    deadlines: tuple


@dataclass
class Package:
    releases: set = field(default_factory=set)
    notices: dict = field(default_factory=dict)
    matches: dict = field(default_factory=dict)
    profiles: dict = field(default_factory=dict)
    targets: Targets | None = None

    def scan(self, previous, version, day):
        if version not in self.matches:
            value = number(version)
            ids = tuple(aid for aid, adv in self.notices.items() if adv.affects(value))
            if ids not in self.profiles:
                self.profiles[ids] = Profile(ids, tuple(self.notices[aid].grace for aid in ids))
            self.matches[version] = self.profiles[ids]
        profile = self.matches[version]
        if not profile.ids:
            return None
        if previous and previous.profile is profile:
            return previous
        return ExposureGroup(profile, profile.transition(previous, day))


@dataclass
class Deployment:
    config: dict
    versions: dict = field(default_factory=dict)
    last_scan: int | None = None
    openings: dict = field(default_factory=dict)

    def deadlines(self):
        return {aid: due for profile, dates in self.openings.values()
                for aid, due in zip(profile.ids, dates)}

    def record(self):
        packages = [{"package": p, "version": v} for p, v in sorted(self.versions.items())]
        return {**self.config, "packages": packages, "last_scan_day": self.last_scan}

    def scan(self, day, versions, catalog):
        next_openings = {}
        for name, version in versions.items():
            group = catalog[name].scan(self.openings.get(name), version, day)
            if group is not None:
                next_openings[name] = group
        self.openings = next_openings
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
        package.targets = None
        return 201, {"release": body}

    def post_advisories(self, _, body):
        aid, name = body["advisory_id"], body["package"]
        conflict(aid in self.advisories, "already_exists")
        record = body.copy()
        record["published_day"] = record.pop("day")
        record["exploited_day"] = None
        adv = Advisory(record)
        self.advisories[aid] = adv
        package = self.catalog[name]
        package.notices[aid] = adv
        package.targets = None
        package.matches.clear()
        for profile in package.profiles.values():
            profile.projections.clear()
        package.profiles.clear()
        for dep in self.deployments.values():
            if name in dep.versions and adv.affects(number(dep.versions[name])):
                dep.openings[name] = package.scan(dep.openings.get(name), dep.versions[name], body["day"])
        return 201, {"advisory": record}

    def post_exploited(self, aid, body):
        adv = self.advisories[aid]
        conflict(adv.exploited, "already_exploited")
        adv.record["exploited_day"] = body["day"]
        self.catalog[adv.record["package"]].targets = None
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

    def exposures(self, team, did, limit, cursor):
        if did is not None:
            self.deployment(did, team)
        rows = []
        for key in [did] if did is not None else sorted(self.deployments):
            dep = self.deployments[key]
            if key < cursor[0] or (team is not None and dep.config["team_id"] != team):
                continue
            dates = dep.deadlines()
            for aid in sorted(dates):
                if (key, aid) <= cursor:
                    continue
                if len(rows) == limit:
                    return {"exposures": rows, "has_more": True}
                adv = self.advisories[aid]
                pkg = adv.record["package"]
                deadline = dates[aid]
                opened = deadline - adv.grace
                rows.append({"deployment_id": key, "advisory_id": aid, "package": pkg,
                             "version": dep.versions[pkg], "opened_day": opened,
                             "fix_by": deadline, "exploited": adv.exploited,
                             "overdue": self.day > deadline})
        return {"exposures": rows, "has_more": False}

    def summary(self):
        if self.cached_summary is None:
            count = overdue = exploited = risk = 0
            for dep in self.deployments.values():
                dates = dep.deadlines()
                count += len(dates)
                for aid, deadline in dates.items():
                    adv = self.advisories[aid]
                    late = self.day > deadline
                    overdue += late
                    exploited += adv.exploited
                    risk += dep.config["criticality"] * adv.weight * (5 if late else 1)
            self.cached_summary = {"day": self.day, "open_exposures": count,
                                   "overdue": overdue, "exploited_open": exploited, "risk": risk}
        return self.cached_summary
