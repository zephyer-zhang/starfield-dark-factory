"""Joint upgrade search. Each bit in a domain represents one semantic release."""

from bisect import bisect_left
from itertools import accumulate

from policy import Targets, goals, horizon, record
from versions import version_key


class Domain:
    """Shared release data, invalidated on each catalog change."""

    def __init__(self, package):
        self.ranking = Targets(package, joint=True)
        self.keys = self.ranking.values
        self.index = {key: i for i, key in enumerate(self.keys)}
        self.available = sum(1 << i for i in self.ranking.installable)
        self.needs = {}
        self.outgoing = {}
        self.incoming = {}
        self.link_cache = {}
        self.component = None
        self.closing = {}
        self.bits = {aid: 1 << i for i, aid in enumerate(package.notices)}
        self.clean = (len(self.keys) - 1 in self.ranking.installable and
                      not self.ranking.affected[-1])
        self.weights = {}
        # Prefer low-risk releases when a helper upgrade is forced.
        costs = list(accumulate(self.ranking.base))
        self.preference = sorted(self.ranking.installable, key=lambda i: (costs[i], -i))

    def closing_mask(self, current, goals):
        active = self.ranking.affected[current]
        for aid in goals.ignored:
            active &= ~self.bits[aid]
        key = current, active
        if key not in self.closing:
            self.closing[key] = sum(
                1 << i for i in self.preference
                if i > current and active & ~self.ranking.affected[i])
        return self.closing[key]

    def connect(self, name, package, domains):
        for key, edges in package.requires.items():
            src = self.index[key]
            rules = self.outgoing[src] = {}
            for other, (lo, hi) in edges.items():
                self.needs[other] = self.needs.get(other, 0) | (1 << src)
                target = domains.get(other)
                if target is None:
                    rules[other] = 0
                    continue
                first = bisect_left(target.keys, lo)
                end = bisect_left(target.keys, hi)
                allowed = (1 << end) - (1 << first)
                rules[other] = allowed
                target.incoming.setdefault(name, []).append((1 << src, allowed))

    def limits(self, index):
        """Allowed neighbor versions if this package changes to index."""
        if index not in self.link_cache:
            links = self.outgoing.get(index, {}).copy()
            bit = 1 << index
            for parent, edges in self.incoming.items():
                blocked = sum(src for src, allowed in edges if not allowed & bit)
                if blocked:
                    links[parent] = links.get(parent, -1) & ~blocked
            self.link_cache[index] = links
        return self.link_cache[index]


class Search:
    """Per-deployment domains narrowed by the upgrades already in the plan."""

    def __init__(self, deployment, catalog, paid):
        self.versions = deployment.versions
        self.catalog = catalog
        self.paid = paid
        self.current = {}
        self.possible = {}
        self.fixed = set()
        self.closures = {}

    def prepare(self, root):
        """Load just the connected component of a requested package."""
        if root in self.current:
            return
        for name in self.catalog[root].component:
            text = self.versions.get(name)
            if text is None:
                continue
            domain = self.catalog[name]
            index = domain.index[version_key(name[0], text)]
            self.current[name] = index
            # Staying at the scanned version is legal even when it was yanked.
            newer = domain.available & (-2 << index)
            for other, mask in domain.needs.items():
                if other not in self.versions:
                    newer &= ~mask
            self.possible[name] = (1 << index) | newer

    def closing_targets(self, name, group, day, days):
        self.prepare(name)
        ranking = self.catalog[name].ranking
        choices = ranking.choose(self.current[name], group, day, days)
        if choices:
            self.closures[name] = [i for _, _, i, _ in choices]
        return choices

    def ordered(self, name, mask):
        if mask.bit_count() == 1:
            yield mask.bit_length() - 1
            return
        # Try shared releases already paid for first. Every allowed value
        # remains available for backtracking, including non-closing helpers.
        free = self.paid.get(name, 0)
        for subset in (mask & free, mask & ~free):
            if not subset:
                continue
            for i in self.closures.get(name, ()):
                if subset & (1 << i):
                    yield i
                    subset ^= 1 << i
            if subset:
                for i in self.catalog[name].preference:
                    if subset & (1 << i):
                        yield i

    def extend(self, name, remaining, goals):
        if name in self.fixed:
            return None
        self.prepare(name)
        choices = self.possible[name] & self.catalog[name].closing_mask(self.current[name], goals)
        if not choices:
            return None
        domains = self.possible.copy()
        domains[name] = choices
        result = self.resolve(domains, {name}, {}, remaining)
        if result is None:
            return None
        self.possible, changes, left = result
        self.fixed.update(changes)
        for other, index in changes.items():
            if other[0] != "plain":
                self.paid[other] = self.paid.get(other, 0) | (1 << index)
        return changes, left

    def propagate(self, domains, forced):
        """Remove unsupported values before multiplying independent branches.

        For each forced upgrade, union the neighbor values supported by its
        alternatives. A value with no match in even one neighbor is impossible.
        Removing a neighbor's scanned value makes that package forced too.
        """
        dirty = set(forced)
        while dirty:
            name = dirty.pop()
            domain = self.catalog[name]
            values = domains[name]
            supported = 0
            # Only neighbors constrained by *every* choice can be narrowed.
            common = None
            while values:
                bit = values & -values
                values -= bit
                links = domain.limits(bit.bit_length() - 1)
                if any(not (domains[peer] & allowed) for peer, allowed in links.items()
                       if peer in domains):
                    continue
                supported |= bit
                if common is None:
                    common = {p: mask for p, mask in links.items() if p in domains}
                elif common:
                    common = {p: mask | links[p] for p, mask in common.items() if p in links}
            if not supported:
                return False
            common[name] = supported
            for peer, allowed in common.items():
                narrowed = domains[peer] & allowed
                if narrowed == domains[peer]:
                    continue
                domains[peer] = narrowed
                if not narrowed & (1 << self.current[peer]):
                    forced.add(peer)
                # Revisit every forced neighbor that could lose support.
                other = self.catalog[peer]
                dirty.update(forced.intersection(other.needs))
                dirty.update(forced.intersection(other.incoming))
                if peer in forced and peer != name:
                    dirty.add(peer)
        return True

    def resolve(self, domains, forced, changes, remaining):
        # Only follow the connected component reached by changed packages.
        # An unchanged pair may have a broken edge. If every unassigned
        # package can stay put, the current simultaneous assignment suffices.
        if not forced:
            return domains, changes, remaining
        if len(forced) > 1:
            # Resolve singleton domains directly instead of propagating
            # all remaining alternatives again after every forced step.
            name = min(forced, key=lambda n: (domains[n].bit_count(), n))
            if domains[name].bit_count() > 1:
                if not self.propagate(domains, forced):
                    return None
                name = min(forced, key=lambda n: (domains[n].bit_count(), n))
            needed = sum(not (domains[n] & self.paid.get(n, 0)) for n in forced)
            if needed > remaining:
                return None
        else:
            name = next(iter(forced))
            needed = 0
        free = self.paid.get(name, 0)
        can_pay = remaining > 0 and (needed < remaining or not (domains[name] & free))
        candidates = domains[name] if can_pay else domains[name] & free
        domain = self.catalog[name]
        failed = set()
        for i in self.ordered(name, candidates):
            bit = 1 << i
            cost = 0 if bit & free else 1
            next_domains = domains.copy()
            pending = forced - {name}
            for peer, allowed in domain.limits(i).items():
                if peer not in domains:
                    continue  # absent parents, missing targets pruned at setup
                narrowed = domains[peer] & allowed
                if not narrowed:
                    break
                next_domains[peer] = narrowed
                if (peer not in self.fixed and peer not in changes
                        and not narrowed & (1 << self.current[peer])):
                    pending.add(peer)
            else:
                # After both directions of every incident edge have been
                # applied, equal residual domains and cost imply the same
                # subproblem. This also prunes independent dead ends.
                if pending and candidates.bit_count() > 1:
                    state = cost, tuple(next_domains.values())
                    if state in failed:
                        continue
                    failed.add(state)
                next_domains[name] = bit
                changes[name] = i
                result = self.resolve(next_domains, pending, changes, remaining - cost)
                if result is not None:
                    return result
                del changes[name]
        return None


def clean_sweep(fleet, eligible, slots, skip_impossible):
    """Try closing every eligible exposure without opening another one.

    A fleet can share one clean target per affected package when the newest
    installable releases are compatible. Otherwise use the full search.
    """
    targets = {}
    paid = set()
    output = []
    for did, (dep, objectives) in eligible.items():
        final = {}
        for name in dep.versions:
            if name not in objectives:
                continue
            package = fleet.catalog[name]
            if name not in targets:
                target = max(package.releases.keys() - package.yanked, default=None)
                if target is None or any(a.affects(target) for a in package.notices.values()):
                    return None
                targets[name] = target, package.releases[target], package.requires.get(target, {})
            target, version, needs = targets[name]
            if target <= version_key(name[0], dep.versions[name]):
                return None
            if needs and not needs.keys() <= dep.versions.keys():
                # Missing dependencies cannot be installed on this deployment.
                # Skip only if every newer option is independently impossible.
                if not skip_impossible:
                    return None
                current = version_key(name[0], dep.versions[name])
                if any(key > current and key not in package.yanked
                       and package.requires.get(key, {}).keys() <= dep.versions.keys()
                       for key in package.releases):
                    return None
                continue
            if name[0] == "plain" or name not in paid:
                slots -= 1
                if slots < 0:
                    return None
                paid.add(name)
            final[name] = target
            output.append(record(did, name, version))
        for name, text in dep.versions.items():
            package = fleet.catalog[name]
            if not package.requires:
                continue
            value = final[name] if name in final else version_key(name[0], text)
            for peer, (lo, hi) in package.requires.get(value, {}).items():
                if name in final or peer in final:
                    if peer not in dep.versions:
                        return None
                    other = final[peer] if peer in final else version_key(peer[0], dep.versions[peer])
                    if not lo <= other < hi:
                        return None
    return output


def build_catalog(packages):
    catalog = {n: Domain(p) for n, p in packages.items() if p.releases}
    for name, domain in catalog.items():
        domain.connect(name, packages[name], catalog)
    # Include potential edges from all releases, in both directions.
    for name, domain in catalog.items():
        if domain.component is not None:
            continue
        component = set()
        todo = [name]
        while todo:
            peer = todo.pop()
            if peer in component or peer not in catalog:
                continue
            node = catalog[peer]
            node.component = component
            component.add(peer)
            todo.extend(node.needs)
            todo.extend(node.incoming)
    return catalog


def joint_upgrades(fleet, day, slots, generation=4):
    if not slots:
        return []
    eligible = {}
    for did, dep in fleet.deployments.items():
        if dep.openings and day % 7 in dep.config["windows"] and not dep.frozen(day):
            objectives = goals(fleet, dep, day) if dep.acceptances else dep.openings
            eligible[did] = dep, objectives
    complete = clean_sweep(fleet, eligible, slots, generation >= 4)
    if complete is not None:
        return complete
    if fleet.domains is None:
        fleet.domains = build_catalog(fleet.catalog)
    catalog = fleet.domains

    # Rank shared opportunities together. Each attempt still examines all
    # closing versions, because an incoming constraint may rule out the best.
    paid = {}
    searches = {}
    groups = {}
    clean = {}
    for did, (dep, objectives) in eligible.items():
        if objectives is dep.openings:
            objectives = goals(fleet, dep, day)
            eligible[did] = dep, objectives
        search = searches[did] = Search(dep, catalog, paid)
        days = horizon(dep, day)
        for name, group in objectives.items():
            domain = catalog[name]
            if domain.clean and name[0] != "plain":
                # With a clean newest release the best unconstrained target
                # is known. Rank by aggregate base risk. The closing mask
                # still includes every fallback, even a negative net gain.
                profile = group[0]
                if profile not in domain.weights:
                    domain.weights[profile] = sum(domain.ranking.notices[a].weight
                                                  for a in profile.ids)
                gain = domain.weights[profile] * days * dep.config["criticality"]
                clean.setdefault(name, []).append((gain, len(profile.ids), did))
                continue
            choices = search.closing_targets(name, group, day, days)
            if not choices:
                continue
            gain, count, index, _ = choices[0]
            single = name[0] == "plain" or gain < 0
            key = (name, index, did if single else "")
            groups.setdefault(key, []).append((gain * dep.config["criticality"], count, did))
    for name, members in clean.items():
        groups[name, len(catalog[name].keys) - 1, ""] = members

    def priority(key):
        members = groups[key]
        return (-sum(g for g, _, _ in members), -sum(n for _, n, _ in members), key)

    output = []
    remaining = slots
    for name, index, owner in sorted(groups, key=priority):
        if not remaining and name not in paid:
            continue
        for gain, _, did in sorted(groups[name, index, owner], reverse=True):
            if not remaining and (gain < 0 or name not in paid):
                continue
            objectives = eligible[did][1]
            result = searches[did].extend(name, remaining, objectives[name][0])
            if result is None:
                continue
            changes, remaining = result
            for other, choice in changes.items():
                output.append(record(did, other, catalog[other].ranking.versions[choice]))
    # The search for a pair with remaining capacity is exhaustive. Later
    # commitments cannot make a failed extension feasible: their changes on
    # this deployment could already have been included, at no higher cost
    # than all the slots spent since. Each pair therefore needs one walk.
    return output
