"""Compare all closing upgrades by net risk avoided until the next window."""

from bisect import bisect_left

from contract import number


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
        self.versions = sorted(package.releases, key=number)
        values = list(map(number, self.versions))
        boundaries = {0}
        self.intervals = {}
        # Prefix sums recover the risk of *all* advisories at each target,
        # including new exposures. Those cannot go overdue within seven days.
        self.base = [0] * (len(values) + 1)
        for aid, adv in package.notices.items():
            self.intervals[aid] = list(spans(values, adv.ranges))
            for start, end in self.intervals[aid]:
                boundaries.update((start, end))
                self.base[start] += adv.weight
                self.base[end] -= adv.weight
        # Within one interval between advisory boundaries no release can
        # close anything, so all starting versions have the same options.
        self.start = {}
        first = 0
        for i, version in enumerate(self.versions):
            if i in boundaries:
                first = i
            self.start[version] = first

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
            self.decisions[key] = self.best(running, active, days)
        return self.decisions[key]

    def best(self, running, active, days):
        if running == len(self.versions) - 1:
            return None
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
        best = None
        for i, version in enumerate(self.versions):
            remaining += counts[i]
            loss += costs[i]
            if i > running and remaining < len(active):
                # Prefer closing more, then the newest version on equal gains.
                choice = (before - loss, len(active) - remaining, i, version)
                if best is None or choice > best:
                    best = choice
        return best


def upgrades(fleet, day, slots):
    if not slots:
        return []
    choices = []
    targets = {}
    decisions = {}
    for did, dep in fleet.deployments.items():
        windows = dep.config["windows"]
        if day % 7 not in windows or not dep.openings:
            continue
        days = min((w - day) % 7 or 7 for w in windows)
        for name, group in dep.openings.items():
            if name not in targets:
                package = fleet.catalog[name]
                if package.targets is None:
                    package.targets = Targets(package)
                targets[name] = package.targets
            current = targets[name].start[dep.versions[name]]
            # Shared opening history, current version and horizon determine
            # the choice. Criticality scales every option equally for the pair.
            key = (name, current, group.deadlines, days)
            if key not in decisions:
                decisions[key] = targets[name].choose(current, group, day, days)
            choice = decisions[key]
            if choice is not None:
                saved, closed, _, version = choice
                choices.append((-saved * dep.config["criticality"], -closed, did, name, version))

    # Negative and zero gains still occupy slots when closing upgrades remain.
    choices.sort()
    return [{"deployment_id": did, "package": name, "version": version}
            for _, _, did, name, version in choices[:slots]]
