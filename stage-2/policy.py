"""Compare all closing upgrades by net risk avoided until the next window."""

from bisect import bisect_left
from heapq import heapify, heappop, heappush

from versions import version_key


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
    def __init__(self, package):
        self.notices = package.notices
        self.decisions = {}
        values = sorted(package.releases)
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

    def choose(self, running, group, day, days):
        # Earlier opening dates only affect the ranking via the number of
        # overdue days in this window. Share scores across equivalent histories.
        last = day + days - 1
        late = tuple([0 if due >= last else days if due < day else last - due
                      for due in group.deadlines])
        key = (running, days, late)
        if key not in self.decisions:
            if len(self.decisions) >= 1024:
                self.decisions.clear()
            active = [(aid, self.notices[aid].weight, extra)
                      for aid, extra in zip(group.profile.ids, late)]
            self.decisions[key] = self.options(running, active, days)
        return self.decisions[key]

    def options(self, running, active, days):
        if running == len(self.versions) - 1 or not self.installable:
            return ()
        if len(self.installable) == 1:
            i, mask = next(iter(self.installable.items()))
            if i <= running:
                return ()
            if not mask:
                gain = sum(weight * (days + 4 * late) for _, weight, late in active)
                return ((gain, len(active), i, self.versions[i]),)
        # A retained exposure keeps its own deadline. Add just the overdue
        # surcharge to the interval, and track how many old exposures remain.
        costs = [value * days for value in self.base]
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
        if self.shared or not choices:
            return choices
        return (max(choices),)


def candidates(fleet, day):
    """Yield a deployment/package and its closing targets, with net gains."""
    decisions = {}
    for did, dep in fleet.deployments.items():
        windows = dep.config["windows"]
        if day % 7 not in windows or not dep.openings or dep.frozen(day):
            continue
        # Forecast up to a week. No new exposure can become overdue in that
        # interval, and even an indefinite freeze requires at most seven checks.
        days = next((d for d in range(1, 7)
                     if (day + d) % 7 in windows and not dep.frozen(day + d)), 7)
        for name, group in dep.openings.items():
            package = fleet.catalog[name]
            if package.targets is None:
                package.targets = Targets(package)
            targets = package.targets
            current = targets.start[version_key(name[0], dep.versions[name])]
            key = (name, current, group.deadlines, days)
            if key not in decisions:
                decisions[key] = targets.choose(current, group, day, days)
            options = decisions[key]
            if options:
                yield did, name, dep.config["criticality"], options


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
    shared = {}
    fallback = []
    for did, name, criticality, options in candidates(fleet, day):
        if name[0] == "plain":
            gain, closed, _, version = options[0]
            independent.append((-gain * criticality, -closed, did, name, version))
            continue
        best = options[0] if len(options) == 1 else max(options)
        if best[0] < 0:
            gain, closed, _, version = best
            fallback.append((-gain * criticality, -closed, did, name, version))
            continue
        for gain, closed, index, version in options:
            if gain >= 0:
                slot = (name, index, version)
                shared.setdefault(slot, []).append((gain * criticality, closed, did))

    independent.sort()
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
            members = [m for m in shared[slot] if (m[2], name) not in assigned]
            if not members:
                continue
            if len(members) != len(shared[slot]):
                shared[slot] = members
                heappush(queue, (priority(slot, members), slot))
                continue
            selected.add((name, version))
            for _, _, did in sorted(members, key=lambda m: m[2]):
                assigned.add((did, name))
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
