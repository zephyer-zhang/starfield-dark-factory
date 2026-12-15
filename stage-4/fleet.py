"""The current fleet, with exposure openings retained across vulnerable scans."""

from dataclasses import dataclass, field
from bisect import bisect_right
from operator import itemgetter
from functools import lru_cache

from contract import Refusal, found, package_id
from versions import bounds, version_key
from policy import Targets, upgrades
from joint import joint_upgrades


def conflict(condition, code):
    if condition:
        raise Refusal(409, code)


@dataclass
class Advisory:
    record: dict

    def __post_init__(self):
        self.package = package_id(self.record)
        self.ranges = [bounds(self.package[0], interval) for interval in self.record["ranges"]]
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
        if previous and previous[0] is self:
            return previous
        if self.day != day:
            self.fresh = tuple(day + grace for grace in self.grace)
            self.day = day
        if not previous:
            return self, self.fresh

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
        return self, (result,) if len(self.ids) == 1 else result


@lru_cache(maxsize=16384)
def package_row(name, version):
    return {"ecosystem": name[0], "package": name[1], "version": version}


@dataclass
class Package:
    ecosystem: str
    releases: dict = field(default_factory=dict)  # semantic key -> published spelling
    requires: dict = field(default_factory=dict)  # semantic key -> package bounds
    yanked: set = field(default_factory=set)
    notices: dict = field(default_factory=dict)
    matches: dict = field(default_factory=dict)
    profiles: dict = field(default_factory=dict)
    targets: Targets | None = None

    def match(self, text):
        value = version_key(self.ecosystem, text)
        conflict(value not in self.releases, "unknown_release")
        ids = tuple(aid for aid, adv in self.notices.items() if adv.affects(value))
        if ids not in self.profiles:
            self.profiles[ids] = Profile(ids, tuple(self.notices[aid].grace for aid in ids))
        if len(self.matches) >= 4096:
            self.matches.clear()
        self.matches[text] = self.profiles[ids]
        return self.matches[text]


@dataclass(slots=True)
class Inventory:
    """A day's read model. Writers replace dictionaries shared with older days."""
    config: dict
    versions: dict = field(default_factory=dict)
    last_scan: int | None = None
    openings: dict = field(default_factory=dict)

    def deadlines(self, ecosystem=None):
        return {aid: due for name, (profile, dates) in self.openings.items()
                if ecosystem is None or ecosystem == name[0]
                for aid, due in zip(profile.ids, dates)}

    def record(self):
        packages = [package_row(name, self.versions[name]) for name in sorted(self.versions)]
        return {**self.config, "packages": packages, "last_scan_day": self.last_scan}

    def via(self, catalog):
        # Only the presence of an edge matters here, even for a broken range.
        graph = {}
        roots = set(self.versions)
        for name, version in self.versions.items():
            required = catalog[name].requires.get(version_key(name[0], version), ())
            graph[name] = [other for other in required if other in self.versions]
            roots.difference_update(graph[name])
        paths = {name: [] for name in graph}
        for root in sorted(roots):
            pending = [root]
            seen = set()
            while pending:
                current = pending.pop()
                if current not in seen:
                    seen.add(current)
                    paths[current].append(root[1])
                    pending.extend(graph[current])
        return paths


@dataclass
class Deployment(Inventory):
    freezes: list = field(default_factory=list)
    timeline: list = field(default_factory=list)

    def __post_init__(self):
        self.save(0)

    def save(self, day):
        state = Inventory(self.config, self.versions, self.last_scan, self.openings)
        if self.timeline and self.timeline[-1][0] == day:
            self.timeline[-1] = day, state
        else:
            self.timeline.append((day, state))

    def at(self, day):
        if day >= self.timeline[-1][0]:
            return self
        index = bisect_right(self.timeline, day, key=itemgetter(0))
        return self.timeline[index - 1][1]

    def freeze(self, start, end):
        # Keep disjoint inclusive intervals. Calendar cost never depends on
        # how many days a freeze covers.
        intervals = self.freezes
        i = bisect_right(intervals, start, key=itemgetter(0))
        if i and intervals[i - 1][1] + 1 >= start:
            i -= 1
        j = i
        while j < len(intervals) and intervals[j][0] <= end + 1:
            start = min(start, intervals[j][0])
            end = max(end, intervals[j][1])
            j += 1
        intervals[i:j] = [(start, end)]

    def frozen(self, day):
        i = bisect_right(self.freezes, day, key=itemgetter(0))
        return i > 0 and day <= self.freezes[i - 1][1]

    def scan(self, day, versions, catalog):
        next_openings = {}
        for name, version in versions.items():
            package = catalog.get(name)
            if package is None:
                raise Refusal(409, "unknown_release")
            profile = package.matches.get(version) or package.match(version)
            if profile.ids:
                next_openings[name] = profile.transition(self.openings.get(name), day)
        self.openings = next_openings
        self.versions = versions
        self.last_scan = day


class Fleet:
    def __init__(self, seed=None):
        self.day = 0
        self.floor = 0
        self.retain_history = True
        self.tokens = {}
        self.used = set()
        self.deployments = {}
        self.catalog = {}
        self.advisories = {}
        self.plans = set()
        self.summaries = {}
        self.related = set()
        self.domains = None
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

    def execute(self, actor, operation, resource, body):
        day = body["day"]
        conflict(day < self.day, "stale_time")
        # Each operation makes all its state checks before changing the fleet.
        if operation == "freezes":
            dep = self.deployment(body["deployment_id"], actor[1])
            dep.freeze(body["from"], body["until"])
            result = 201, {"freeze": body}
        else:
            result = getattr(self, "post_" + operation)(resource, body)
        self.day = day
        if operation in ("releases", "advisories", "exploited", "yanks"):
            self.domains = None
        self.summaries.pop(day, None)
        return result

    def post_tokens(self, _, body):
        target = (body.get("role", "team"), body.get("team_id"))
        found(target in self.tokens)
        conflict(body["token"] in self.used, "token_taken")
        self.tokens[target] = body["token"]
        self.used.add(body["token"])
        return 200, {"token": {k: v for k, v in body.items() if k != "token"}}

    def post_releases(self, _, body):
        name = package_id(body)
        package = self.catalog.setdefault(name, Package(name[0]))
        value = version_key(name[0], body["version"])
        conflict(value in package.releases, "already_released")
        package.releases[value] = body["version"]
        requires = body.get("requires", [])
        if requires:
            package.requires[value] = {
                (name[0], item["package"]): bounds(name[0], item["range"]) for item in requires
            }
            self.related.add(name)
            self.related.update(package.requires[value])
        package.targets = None
        return 201, {"release": {**body, "ecosystem": name[0], "requires": requires}}

    def post_yanks(self, _, body):
        name = package_id(body)
        package = self.catalog.get(name)
        value = version_key(name[0], body["version"])
        conflict(package is None or value not in package.releases, "unknown_release")
        conflict(value in package.yanked, "already_yanked")
        package.yanked.add(value)
        package.targets = None
        return 200, {"yank": {**body, "ecosystem": name[0], "version": package.releases[value]}}

    def post_advisories(self, _, body):
        aid, name = body["advisory_id"], package_id(body)
        conflict(aid in self.advisories, "already_exists")
        record = {**body, "ecosystem": name[0]}
        record["published_day"] = record.pop("day")
        record["exploited_day"] = None
        adv = Advisory(record)
        self.advisories[aid] = adv
        package = self.catalog.setdefault(name, Package(name[0]))
        package.notices[aid] = adv
        package.targets = None
        package.matches.clear()
        for profile in package.profiles.values():
            profile.projections.clear()
        package.profiles.clear()
        for dep in self.deployments.values():
            if name in dep.versions:
                text = dep.versions[name]
                if adv.affects(version_key(name[0], text)):
                    profile = package.matches.get(text) or package.match(text)
                    dep.openings = dep.openings.copy()
                    dep.openings[name] = profile.transition(dep.openings.get(name), body["day"])
                    if self.retain_history:
                        dep.save(body["day"])
        return 201, {"advisory": record}

    def post_exploited(self, aid, body):
        adv = self.advisories[aid]
        conflict(adv.exploited, "already_exploited")
        adv.record["exploited_day"] = body["day"]
        self.catalog[adv.package].targets = None
        return 200, {"advisory": adv.record}

    def post_scans(self, did, body):
        dep = self.deployments[did]
        dep.scan(body["day"], body["versions"], self.catalog)
        if self.retain_history:
            dep.save(body["day"])
        return 200, {"deployment": dep}

    def post_changes(self, did, body):
        dep = self.deployments[did]
        dep.config = dep.config.copy()
        for key in ("criticality", "windows"):
            if key in body:
                dep.config[key] = body[key]
        if self.retain_history:
            dep.save(body["day"])
        return 200, {"deployment": dep}

    def post_plans(self, _, body):
        day = body["day"]
        conflict(day in self.plans, "already_planned")
        # No requirements were possible in earlier journals. Keep the
        # original fast path and its deterministic historical plan order.
        select = joint_upgrades if self.related else upgrades
        plan = {**body, "upgrades": select(self, day, body["slots"])}
        self.plans.add(day)  # the journal retains the complete original plan
        return 201, {"plan": plan}

    def exposures(self, team, did, limit, cursor, ecosystem, day=None):
        day = self.day if day is None else day
        if did is not None:
            self.deployment(did, team)
        rows = []
        for key in [did] if did is not None else sorted(self.deployments):
            dep = self.deployments[key].at(day)
            if key < cursor[0] or (team is not None and dep.config["team_id"] != team):
                continue
            dates = dep.deadlines(ecosystem)
            paths = None
            for aid in sorted(dates):
                if (key, aid) <= cursor:
                    continue
                adv = self.advisories[aid]
                eco, pkg = adv.package
                if len(rows) == limit:
                    return {"exposures": rows, "has_more": True}
                deadline = dates[aid]
                opened = deadline - adv.grace
                if paths is None:
                    paths = dep.via(self.catalog)
                flagged = adv.record["exploited_day"]
                rows.append({"deployment_id": key, "advisory_id": aid, "package": pkg,
                             "ecosystem": eco, "version": dep.versions[adv.package],
                             "via": paths[adv.package], "opened_day": opened,
                             "fix_by": deadline, "exploited": flagged is not None and flagged <= day,
                             "overdue": day > deadline})
        return {"exposures": rows, "has_more": False}

    def summary(self, day=None):
        day = self.day if day is None else day
        if day in self.summaries:
            return self.summaries[day]
        weights = {}
        for aid, advisory in self.advisories.items():
            flagged = advisory.record["exploited_day"]
            active = flagged is not None and flagged <= day
            weights[aid] = active, advisory.record["severity"] * (10 if active else 1)
        count = overdue = exploited = risk = 0
        for deployment in self.deployments.values():
            state = deployment.at(day)
            score = 0
            for profile, dates in state.openings.values():
                count += len(dates)
                for aid, due in zip(profile.ids, dates):
                    active, weight = weights[aid]
                    late = day > due
                    overdue += late
                    exploited += active
                    score += weight * (5 if late else 1)
            risk += score * state.config["criticality"]
        if len(self.summaries) >= 256:
            self.summaries.clear()
        self.summaries[day] = {"day": day, "open_exposures": count, "overdue": overdue,
                               "exploited_open": exploited, "risk": risk}
        return self.summaries[day]
