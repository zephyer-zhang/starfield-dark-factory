"""Compare all closing upgrades by net risk avoided until the next window."""

from bisect import bisect_left
from collections import defaultdict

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
        self.versions = sorted(package.releases, key=number)
        values = list(map(number, self.versions))
        self.index = {v: i for i, v in enumerate(self.versions)}
        self.intervals = {}
        # Prefix sums recover the risk of *all* advisories at each target,
        # including new exposures. Those cannot go overdue within seven days.
        self.base = [0] * (len(values) + 1)
        for aid, adv in package.notices.items():
            self.intervals[aid] = list(spans(values, adv.ranges))
            for start, end in self.intervals[aid]:
                self.base[start] += adv.weight
                self.base[end] -= adv.weight

    def best(self, current, active, days):
        running = self.index[current]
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
    for did, dep in fleet.deployments.items():
        windows = dep.config["windows"]
        if day % 7 not in windows or not dep.opened:
            continue
        days = min((w - day) % 7 or 7 for w in windows)
        active = defaultdict(list)
        for aid, opened in dep.opened.items():
            adv = fleet.advisories[aid]
            late_days = max(0, min(days, day + days - 1 - (opened + adv.grace)))
            active[adv.record["package"]].append((aid, adv.weight, late_days))
        for name, exposures in active.items():
            if name not in targets:
                targets[name] = Targets(fleet.catalog[name])
            choice = targets[name].best(dep.versions[name], exposures, days)
            if choice is not None:
                saved, closed, _, version = choice
                choices.append((-saved * dep.config["criticality"], -closed, did, name, version))

    # Negative and zero gains still occupy slots when closing upgrades remain.
    choices.sort()
    return [{"deployment_id": did, "package": name, "version": version}
            for _, _, did, name, version in choices[:slots]]
