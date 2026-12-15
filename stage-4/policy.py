"""Compare all closing upgrades by net risk avoided until the next window."""

from bisect import bisect_left
from functools import lru_cache
from typing import NamedTuple
from heapq import heapify, heappop, heappush
from itertools import accumulate
from operator import xor

from versions import version_key


class Goals(NamedTuple):
    ids: tuple
    ignored: tuple


def goals(fleet, dep, day):
    """Leave accepted advisories off the closure list, even on mixed packages.

    An acceptance can cover a newly exposed target too, so exclude its
    forecast cost whether or not the running release is vulnerable.
    """
    ignored = {}
    for aid in dep.acceptances:
        if dep.accepted_until(aid, day) is not None:
            name = fleet.advisories[aid].package
            ignored.setdefault(name, []).append(aid)
    result = {}
    for name, (profile, opened) in dep.openings.items():
        exclude = ignored.get(name, ())
        notices = fleet.catalog[name].notices
        if exclude:
            blocked = set(exclude)
            pairs = [(aid, start) for aid, start in zip(profile.ids, opened) if aid not in blocked]
            if not pairs:
                continue
            ids, opened = zip(*pairs)
        else:
            ids = profile.ids
        dates = tuple(start + notices[aid].current.grace for aid, start in zip(ids, opened))
        result[name] = Goals(ids, tuple(exclude)), dates
    return result


def spans(values, ranges):
    """Disjoint half-open slices of the numeric release list for one advisory."""
    end = 0
    for lo, hi in sorted(ranges):
        left = max(end, bisect_left(values, lo))
        right = bisect_left(values, hi)
        if left < right:
            yield left, right
            end = right


class Targets:
    def __init__(self, package, joint=False):
        self.notices = package.notices
        self.decisions = {}
        self.joint = joint
        values = self.values = sorted(package.releases)
        self.versions = [package.releases[value] for value in values]
        self.shared = package.ecosystem != "plain"
        boundaries = {0}
        self.intervals = {}
        # Prefix sums recover the risk of *all* advisories at each target,
        # including new exposures. Those cannot go overdue within seven days.
        self.base = [0] * (len(values) + 1)
        toggles = [0] * (len(values) + 1)
        for bit, (aid, adv) in enumerate(package.notices.items()):
            self.intervals[aid] = list(spans(values, adv.ranges))
            for start, end in self.intervals[aid]:
                boundaries.update((start, end))
                toggles[start] ^= 1 << bit
                toggles[end] ^= 1 << bit
                self.base[start] += adv.weight
                self.base[end] -= adv.weight
        if joint:
            # Incoming constraints may distinguish any two releases, even
            # with identical advisories and outgoing requirements.
            self.installable = {i: True for i, value in enumerate(values)
                                if value not in package.yanked}
            self.affected = list(accumulate(toggles[:-1], xor))
            return
        # Within one interval between advisory boundaries no release can
        # close anything, so all starting versions have the same options.
        self.start = {}
        first = 0
        latest = {}
        mask = 0
        for i, value in enumerate(values):
            mask ^= toggles[i]
            if i in boundaries:
                first = i
            self.start[value] = first
            if value not in package.yanked:
                latest[first] = (i, mask)
        # A later target affected by a subset of the same advisories can
        # replace an earlier one on every deployment, at no greater loss.
        self.installable = {}
        for i, mask in reversed(latest.values()):
            if not any(mask & newer == newer for newer in self.installable.values()):
                self.installable[i] = mask
        # If the newest installable release is clean, every earlier target
        # is dominated. All eligible deployments can use the same slot.
        self.clean = None
        self.weights = {}
        if self.shared and len(self.installable) == 1:
            index, mask = next(iter(self.installable.items()))
            if not mask:
                self.clean = index

    def choose(self, running, group, day, days):
        # Earlier opening dates only affect the ranking via the number of
        # overdue days in this window. Share scores across equivalent histories.
        profile, deadlines = group
        last = day + days - 1
        late = tuple([0 if due >= last else days if due < day else last - due
                      for due in deadlines])
        key = (running, profile, days, late)
        if key not in self.decisions:
            if len(self.decisions) >= 1024:
                self.decisions.clear()
            active = [(aid, self.notices[aid].weight, extra)
                      for aid, extra in zip(profile.ids, late)]
            self.decisions[key] = self.options(running, active, days, profile.ignored)
        return self.decisions[key]

    def options(self, running, active, days, ignored):
        if running == len(self.versions) - 1 or not self.installable:
            return ()
        if not self.joint and len(self.installable) == 1:
            i, mask = next(iter(self.installable.items()))
            if i <= running:
                return ()
            if not mask:
                gain = sum(weight * (days + 4 * late) for _, weight, late in active)
                return ((gain, len(active), i, self.versions[i]),)
        # A retained exposure keeps its own deadline. Add just the overdue
        # surcharge to the interval, and track how many old exposures remain.
        costs = [value * days for value in self.base]
        for aid in ignored:
            adjustment = self.notices[aid].weight * days
            for start, end in self.intervals[aid]:
                costs[start] -= adjustment
                costs[end] += adjustment
        counts = [0] * len(costs)
        before = 0
        for aid, weight, late_days in active:
            extra = 4 * late_days * weight
            before += weight * days + extra
            for start, end in self.intervals[aid]:
                costs[start] += extra
                costs[end] -= extra
                counts[start] += 1
                counts[end] -= 1

        remaining = loss = 0
        choices = []
        for i, version in enumerate(self.versions):
            remaining += counts[i]
            loss += costs[i]
            if i > running and remaining < len(active) and i in self.installable:
                # Prefer closing more, then the newest version on equal gains.
                choices.append((before - loss, len(active) - remaining, i, version))
        if self.joint:
            return sorted(choices, reverse=True)
        if self.shared or not choices:
            return choices
        return (max(choices),)


def horizon(dep, day):
    # Even an indefinite freeze requires at most six checks. No newly
    # opened exposure can go overdue during this forecast.
    windows = dep.config["windows"]
    return next((d for d in range(1, 7)
                 if (day + d) % 7 in windows and not dep.frozen(day + d)), 7)


def candidates(fleet, day, clean):
    """Yield a deployment/package and its closing targets, with net gains."""
    decisions = {}
    by_release = {}
    by_name = {}
    for did, dep in fleet.deployments.items():
        windows = dep.config["windows"]
        if day % 7 not in windows or not dep.openings or dep.frozen(day):
            continue
        days = horizon(dep, day)
        for name, group in goals(fleet, dep, day).items():
            targets = by_name.get(name)
            if targets is None:
                package = fleet.catalog[name]
                if package.targets is None:
                    package.targets = Targets(package)
                targets = by_name[name] = package.targets
            criticality = dep.config["criticality"]
            if targets.clean == len(targets.versions) - 1:
                # The running version is affected, so it must be older.
                clean.setdefault(name, []).append((did, group, days, criticality))
                continue
            release = (name, dep.versions[name])
            current = by_release.get(release)
            if current is None:
                current = by_release[release] = targets.start[version_key(name[0], release[1])]
            key = (targets, current, group, days)
            options = decisions.get(key)
            if options is None:
                options = decisions[key] = targets.choose(current, group, day, days)
            if options:
                yield did, name, criticality, options


def rank_clean(fleet, clean, day, slots, competitors):
    """Use a lower bound only when the exact scores cannot affect selection."""
    for name, members in clean.items():
        targets = fleet.catalog[name].targets
        index = targets.clean
        slot = name, index, targets.versions[index]
        scored = []
        for did, (profile, _), days, criticality in members:
            if profile not in targets.weights:
                targets.weights[profile] = sum(targets.notices[a].weight for a in profile.ids)
            scored.append((targets.weights[profile] * days * criticality, len(profile.ids), did))
        # Even if every other clean group wins, this group is guaranteed
        # a slot when it strictly beats all other possible competitors.
        if len(clean) > slots or sum(m[0] for m in scored) <= competitors:
            scored = []
            for did, (profile, deadlines), days, criticality in members:
                gain = sum(targets.notices[a].weight * (days + 4 * min(days, max(0, day + days - 1 - due)))
                           for a, due in zip(profile.ids, deadlines))
                scored.append((gain * criticality, len(profile.ids), did))
        yield slot, scored


@lru_cache(maxsize=32768)
def record(did, name, version):
    return {"deployment_id": did, "ecosystem": name[0], "package": name[1], "version": version}


def priority(slot, members):
    # Heap scores are upper bounds until any overlapping assignments have
    # been removed. Deterministic ties prefer more closures then lower ids.
    name, index, _ = slot
    return (-sum(m[0] for m in members), -sum(m[1] for m in members),
            min(m[2] for m in members), name, -index)


def upgrades(fleet, day, slots):
    if not slots:
        return []
    independent = []
    clean = {}
    shared = {}
    fallback = []
    overlapping = False
    for did, name, criticality, options in candidates(fleet, day, clean):
        if name[0] == "plain":
            gain, closed, _, version = options[0]
            independent.append((-gain * criticality, -closed, did, name, version))
            continue
        if len(options) == 1:
            gain, closed, index, version = options[0]
            if gain >= 0:
                slot = (name, index, version)
                shared.setdefault(slot, []).append((gain * criticality, closed, did))
            else:
                fallback.append((-gain * criticality, -closed, did, name, version))
            continue
        best = max(options)
        if best[0] < 0:
            gain, closed, _, version = best
            fallback.append((-gain * criticality, -closed, did, name, version))
            continue
        overlapping = True
        for gain, closed, index, version in options:
            if gain >= 0:
                slot = (name, index, version)
                shared.setdefault(slot, []).append((gain * criticality, closed, did))

    independent.sort()
    if clean:
        highest = max((sum(m[0] for m in group) for group in shared.values()), default=-1)
        if independent:
            highest = max(highest, -independent[0][0])
        shared.update(rank_clean(fleet, clean, day, slots, highest))
    if not shared and not fallback:
        return [record(did, name, v) for _, _, did, name, v in independent[:slots]]

    # A plain slot contains exactly one upgrade. Represent it separately so
    # that even identical targets on different deployments are charged.
    queue = [(priority(slot, members), slot) for slot, members in shared.items()]
    heapify(queue)
    assigned = set()
    selected = set()
    output = []
    used = pos = 0
    while used < slots and (queue or pos < len(independent)):
        if pos < len(independent) and (not queue or independent[pos][:4] <= queue[0][0][:4]):
            if independent[pos][0] > 0:
                break
            _, _, did, name, version = independent[pos]
            pos += 1
            output.append(record(did, name, version))
        else:
            _, slot = heappop(queue)
            name, _, version = slot
            members = shared[slot]
            if overlapping:
                members = [m for m in members if (m[2], name) not in assigned]
                if not members:
                    continue
                if len(members) != len(shared[slot]):
                    shared[slot] = members
                    heappush(queue, (priority(slot, members), slot))
                    continue
                assigned.update((m[2], name) for m in members)
            selected.add((name, version))
            for _, _, did in sorted(members, key=lambda m: m[2]):
                output.append(record(did, name, version))
        used += 1

    # Nonpositive closers must not leave unused capacity. Negative gains are
    # deferred until all better alternatives have been consumed.
    if used < slots:
        fallback.extend(independent[pos:])
        for _, _, did, name, version in sorted(fallback):
            if name[0] == "plain" or (name, version) not in selected:
                used += 1
                selected.add((name, version))
            output.append(record(did, name, version))
            if used == slots:
                break
    return output
