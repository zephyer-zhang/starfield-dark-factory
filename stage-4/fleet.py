"""The current fleet, with exposure openings retained across vulnerable scans."""

from dataclasses import dataclass, field
from bisect import bisect_right, insort_right
from heapq import merge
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
class Revision:
    record: dict

    def __post_init__(self):
        self.package = package_id(self.record)
        ranges = self.record["ranges"] if self.record["withdrawn_day"] is None else ()
        self.ranges = [bounds(self.package[0], interval) for interval in ranges]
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
class Advisory:
    """Coverage and severity follow event time. Discovery follows receipt time."""
    revisions: list = field(default_factory=list)
    discovered: int | None = None

    def revise(self, moment, record):
        self.current = Revision(record)
        self.revisions.append((moment, self.current))

    @property
    def record(self):
        return self.current.record

    @property
    def package(self):
        return self.current.package

    @property
    def weight(self):
        return self.current.weight

    @property
    def ranges(self):
        return self.current.ranges

    def affects(self, value):
        return self.current.affects(value)

    def at(self, moment):
        if moment >= self.revisions[-1][0]:
            return self.current
        index = bisect_right(self.revisions, moment, key=itemgetter(0))
        return self.revisions[index - 1][1] if index else None

    def flagged(self, day, known):
        return (self.discovered is not None and self.discovered <= known
                and self.record["exploited_day"] <= day)


@dataclass(eq=False)
class Profile:
    """Ordered advisory ids shared by versions with identical exposure sets."""
    ids: tuple
    projections: dict = field(default_factory=dict)
    day: int | None = None
    fresh: tuple = ()

    def transition(self, previous, day):
        if previous and previous[0] is self:
            return previous
        if self.day != day:
            self.fresh = (day,) * len(self.ids)
            self.day = day
        if not previous:
            return self, self.fresh

        # Keep the opening of each continuing exposure, even across amendments.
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

    changes: list = field(default_factory=list)
    historical: dict = field(default_factory=dict)

    def match(self, text, moment=None):
        if moment is None or not self.changes or moment >= self.changes[-1]:
            if text in self.matches:
                return self.matches[text]
            cache, key, revision = self.matches, text, None
        else:
            revision = bisect_right(self.changes, moment)
            cache, key = self.historical, (revision, text)
            if key in cache:
                return cache[key]
        value = version_key(self.ecosystem, text)
        conflict(value not in self.releases, "unknown_release")
        if revision is None:
            ids = tuple(aid for aid, adv in self.notices.items() if adv.current.affects(value))
        else:
            ids = tuple(aid for aid, adv in self.notices.items()
                        if (past := adv.at(moment)) and past.affects(value))
        if ids not in self.profiles:
            if len(self.profiles) >= 4096:
                self.profiles.clear()
            self.profiles[ids] = Profile(ids)
        if len(cache) >= 4096:
            cache.clear()
        cache[key] = self.profiles[ids]
        return cache[key]


@dataclass(slots=True)
class Inventory:
    """A day's read model. Writers replace dictionaries shared with older days."""
    config: dict
    versions: dict = field(default_factory=dict)
    last_scan: int | None = None
    openings: dict = field(default_factory=dict)

    def opened(self, ecosystem=None):
        return {aid: opened for name, (profile, dates) in self.openings.items()
                if ecosystem is None or ecosystem == name[0]
                for aid, opened in zip(profile.ids, dates)}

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
    recent: list = field(default_factory=list)
    acceptances: dict = field(default_factory=dict)

    def __post_init__(self):
        self.save(0, 0)

    def save(self, day, receipt):
        # Store only the final snapshot for a given effective and receipt day.
        state = Inventory(self.config, self.versions, self.last_scan, self.openings)
        pos = bisect_right(self.timeline, day, key=itemgetter(0))
        if not pos or self.timeline[pos - 1][0] != day:
            self.timeline.insert(pos, (day, [(receipt, state)]))
            return
        revisions = self.timeline[pos - 1][1]
        if revisions[-1][0] == receipt:
            revisions[-1] = receipt, state
        else:
            revisions.append((receipt, state))

    def at(self, day, known=None):
        pos = bisect_right(self.timeline, day, key=itemgetter(0))
        while pos:
            pos -= 1
            revisions = self.timeline[pos][1]
            if known is None or known >= revisions[-1][0]:
                return revisions[-1][1]
            index = bisect_right(revisions, known, key=itemgetter(0))
            if index:
                return revisions[index - 1][1]
        raise AssertionError("missing reset snapshot")

    def remember(self, moment, versions, config, receipt):
        # A future insertion is always after the end of receipt - 14.
        first = bisect_right(self.recent, (receipt - 14, float("inf")), key=itemgetter(0))
        if first:
            del self.recent[:first]
        if moment[0] > receipt - 14:
            insort_right(self.recent, (moment, versions, config))

    def accept(self, aid, day, until):
        history = self.acceptances.setdefault(aid, [])
        # Endpoints are monotonic because a shorter overlapping interval
        # cannot affect the maximum on any day.
        if not history or until > history[-1][1]:
            history.append((day, until))

    def accepted_until(self, aid, day):
        history = self.acceptances.get(aid)
        if history:
            index = bisect_right(history, day, key=itemgetter(0))
            if index and history[index - 1][1] >= day:
                return history[index - 1][1]
        return None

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

    def scan(self, day, versions, catalog, moment=None):
        next_openings = {}
        for name, version in versions.items():
            package = catalog.get(name)
            if package is None:
                raise Refusal(409, "unknown_release")
            profile = (package.matches.get(version) if moment is None else None)
            if profile is None:
                profile = package.match(version, moment)
            if profile.ids:
                next_openings[name] = profile.transition(self.openings.get(name), day)
        self.openings = next_openings
        self.versions = versions
        self.last_scan = day

    def refresh(self, name, package, moment):
        if name not in self.versions:
            return False
        profile = package.match(self.versions[name], moment)
        previous = self.openings.get(name)
        if profile.ids == (previous[0].ids if previous else ()):
            return False
        self.openings = self.openings.copy()
        if profile.ids:
            self.openings[name] = profile.transition(previous, moment[0])
        else:
            del self.openings[name]
        return True

    def correct(self, moment, versions, fleet):
        day = moment[0]
        before = self.at(day)
        # Validate before replacing any live state.
        for name, text in versions.items():
            package = fleet.catalog.get(name)
            conflict(package is None or version_key(name[0], text) not in package.releases,
                     "unknown_release")
        self.config, self.openings = before.config, before.openings
        self.scan(day, versions, fleet.catalog, moment)
        self.save(day, fleet.day)
        # Later scans supersede the inventory but can inherit shifted openings.
        # Replay all intervening coverage events, including intra-day closes.
        offset = bisect_right(self.recent, moment, key=itemgetter(0))
        start = bisect_right(fleet.coverage, moment, key=itemgetter(0))
        for stamp, data, config in merge(self.recent[offset:], fleet.coverage[start:]):
            if config is not None:
                self.config = config
            elif isinstance(data, dict):
                self.scan(stamp[0], data, fleet.catalog, stamp)
            else:
                # Even a no-op can supersede a previously visible snapshot.
                self.refresh(data, fleet.catalog[data], stamp)
            self.save(stamp[0], fleet.day)


class Fleet:
    def __init__(self, seed=None):
        self.day = 0
        self.floor = 0
        self.knowledge_floor = 0
        self.sequence = 0
        self.coverage = []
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
        if operation in ("advisory", "exploited", "amendments", "withdrawal"):
            found(resource in self.advisories)

    def execute(self, actor, operation, resource, body, generation=4):
        day = body["day"]
        earliest = self.day
        if operation == "scans" and generation >= 4:
            earliest = max(self.knowledge_floor, self.day - 14)
        conflict(day < earliest, "stale_time")
        if operation in ("exploited", "amendments", "withdrawal"):
            conflict(self.advisories[resource].record["withdrawn_day"] is not None, "withdrawn")
        # Each operation makes all its state checks before changing the fleet.
        if operation == "acceptances":
            did, aid = body["deployment_id"], body["advisory_id"]
            dep = self.deployment(did, actor[1])
            conflict(aid not in dep.opened(), "not_exposed")
            dep.accept(aid, day, body["until"])
            result = 201, {"acceptance": {"deployment_id": did, "advisory_id": aid,
                                          "from": day, "until": body["until"]}}
        elif operation == "plans":
            result = self.post_plans(body, generation)
        elif operation == "freezes":
            dep = self.deployment(body["deployment_id"], actor[1])
            dep.freeze(body["from"], body["until"])
            result = 201, {"freeze": body}
        else:
            result = getattr(self, "post_" + operation)(resource, body)
        self.sequence += 1
        self.day = max(day, self.day)
        if operation in ("releases", "advisories", "amendments", "withdrawal", "exploited", "yanks"):
            self.domains = None
        self.summaries.clear()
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
        record.update(exploited_day=None, amended_day=None, withdrawn_day=None)
        adv = self.advisories[aid] = Advisory()
        package = self.catalog.setdefault(name, Package(name[0]))
        package.notices[aid] = adv
        self.revise(adv, record, body["day"])
        return 201, {"advisory": record}

    def revise(self, adv, record, day):
        moment = day, self.sequence
        adv.revise(moment, record)
        name = adv.package
        package = self.catalog[name]
        package.targets = None
        package.matches.clear()
        package.changes.append(moment)
        self.coverage.append((moment, name, None))
        for dep in self.deployments.values():
            if dep.refresh(name, package, moment):
                dep.save(day, day)

    def post_amendments(self, aid, body):
        adv = self.advisories[aid]
        updates = {k: value for k, value in body.items() if k != "day"}
        record = {**adv.record, **updates, "amended_day": body["day"]}
        self.revise(adv, record, body["day"])
        return 200, {"advisory": record}

    def post_withdrawal(self, aid, body):
        adv = self.advisories[aid]
        record = {**adv.record, "withdrawn_day": body["day"]}
        self.revise(adv, record, body["day"])
        return 200, {"advisory": record}

    def post_exploited(self, aid, body):
        adv = self.advisories[aid]
        conflict(adv.discovered is not None, "already_exploited")
        since = body.get("since", body["day"])
        conflict(since < adv.record["published_day"], "before_publication")
        adv.discovered = body["day"]
        adv.record["exploited_day"] = since
        self.catalog[adv.package].targets = None
        return 200, {"advisory": adv.record}

    def post_scans(self, did, body):
        dep = self.deployments[did]
        day, versions = body["day"], body["versions"]
        moment = day, self.sequence
        if day < self.day:
            dep.correct(moment, versions, self)
        else:
            dep.scan(day, versions, self.catalog)
            dep.save(day, day)
        dep.remember(moment, versions, None, max(day, self.day))
        return 200, {"deployment": dep}

    def post_changes(self, did, body):
        dep = self.deployments[did]
        dep.config = dep.config.copy()
        for key in ("criticality", "windows"):
            if key in body:
                dep.config[key] = body[key]
        day = body["day"]
        dep.remember((day, self.sequence), None, dep.config, day)
        dep.save(day, day)
        return 200, {"deployment": dep}

    def post_plans(self, body, generation):
        day = body["day"]
        conflict(day in self.plans, "already_planned")
        # No requirements were possible in earlier journals. Keep the
        # original fast path and its deterministic historical plan order.
        choices = (joint_upgrades(self, day, body["slots"], generation) if self.related
                   else upgrades(self, day, body["slots"]))
        plan = {**body, "upgrades": choices}
        self.plans.add(day)  # the journal retains the complete original plan
        return 201, {"plan": plan}

    def exposures(self, team, did, limit, cursor, ecosystem, day, known):
        moment = day, self.sequence
        if did is not None:
            self.deployment(did, team)
        rows = []
        for key in [did] if did is not None else sorted(self.deployments):
            deployment = self.deployments[key]
            dep = deployment.at(day, known)
            if key < cursor[0] or (team is not None and dep.config["team_id"] != team):
                continue
            dates = dep.opened(ecosystem)
            paths = None
            for aid in sorted(dates):
                if (key, aid) <= cursor:
                    continue
                adv = self.advisories[aid]
                eco, pkg = adv.package
                if len(rows) == limit:
                    return {"exposures": rows, "has_more": True}
                opened = dates[aid]
                deadline = opened + adv.at(moment).grace
                until = deployment.accepted_until(aid, day)
                if paths is None:
                    paths = dep.via(self.catalog)
                rows.append({"deployment_id": key, "advisory_id": aid, "package": pkg,
                             "ecosystem": eco, "version": dep.versions[adv.package],
                             "via": paths[adv.package], "opened_day": opened,
                             "fix_by": deadline, "exploited": adv.flagged(day, known),
                             "accepted_until": until, "overdue": until is None and day > deadline})
        return {"exposures": rows, "has_more": False}

    def summary(self, day, known):
        key = day, known
        if key in self.summaries:
            return self.summaries[key]
        weights = {}
        for aid, advisory in self.advisories.items():
            revision = advisory.at((day, self.sequence))
            if revision is not None:
                active = advisory.flagged(day, known)
                weight = revision.record["severity"] * (10 if active else 1)
                weights[aid] = active, weight, day - revision.grace
        count = overdue = exploited = risk = 0
        for deployment in self.deployments.values():
            state = deployment.at(day, known)
            score = 0
            for profile, dates in state.openings.values():
                count += len(dates)
                for aid, opened in zip(profile.ids, dates):
                    active, weight, threshold = weights[aid]
                    exploited += active
                    if deployment.acceptances and deployment.accepted_until(aid, day) is not None:
                        continue
                    late = opened < threshold
                    overdue += late
                    score += weight * (5 if late else 1)
            risk += score * state.config["criticality"]
        if len(self.summaries) >= 256:
            self.summaries.clear()
        self.summaries[key] = {"day": day, "open_exposures": count, "overdue": overdue,
                               "exploited_open": exploited, "risk": risk}
        return self.summaries[key]
