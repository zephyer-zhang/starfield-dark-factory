"""Immutable, comparable version keys. Wire records retain the submitted text."""

import re
from functools import lru_cache

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
TRIPLE = rf"({NUMBER})\.({NUMBER})\.({NUMBER})"
IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
PATTERNS = {
    "plain": re.compile(TRIPLE),
    "wren": re.compile(rf"{TRIPLE}(?:-({IDENTIFIERS}))?(?:\+{IDENTIFIERS})?"),
    "heron": re.compile(rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})"
                        rf"(?:(a|b|rc|\.post|\.dev)({NUMBER}))?"),
    "crane": re.compile(rf"(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
}
SUFFIX_ORDER = (".dev", "a", "b", "rc", None, ".post")
RUN = re.compile(r"([^0-9]*)([0-9]*)")
# Non-digit runs have an explicit end, between tilde and letters.
RANK = {c: i for i, c in enumerate("~\0ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz.+")}


def crane_part(part):
    runs = []
    # findall includes an empty match at the end. Its end marker makes e.g.
    # '1~' sort before '1', while '1a' sorts after '1'.
    for text, digits in RUN.findall(part):
        if len(digits) > 9:
            return None
        chars = tuple(RANK[c] for c in text) + (RANK["\0"],)
        runs.append((chars, int(digits or 0)))
    return tuple(runs)


@lru_cache(maxsize=32768)
def version_key(ecosystem, version):
    """Return None for invalid text. Only compare keys in the same ecosystem."""
    if len(version) > 64:
        return None
    match = PATTERNS[ecosystem].fullmatch(version)
    if not match:
        return None
    groups = match.groups()
    if ecosystem == "plain":
        return tuple(map(int, groups))
    if ecosystem == "wren":
        core, pre = tuple(map(int, groups[:3])), groups[3]
        if pre is None:
            return core + (1, ())
        parts = []
        for part in pre.split("."):
            if part.isdigit():
                if not re.fullmatch(NUMBER, part):
                    return None
                parts.append((1, int(part)))
            else:
                parts.append((0, part))
        return core + (0, tuple(parts))
    if ecosystem == "heron":
        epoch, release, suffix, serial = groups
        components = tuple(map(int, release.split(".")))
        return (int(epoch or 0), components + (0,) * (5 - len(components)),
                SUFFIX_ORDER.index(suffix), int(serial or 0))
    epoch, upstream, revision = groups
    left, right = crane_part(upstream), crane_part(revision or "0")
    if left is None or right is None:
        return None
    return int(epoch or 0), left, right


def bounds(ecosystem, interval):
    # Every key starts with a nonnegative integer of at most nine digits.
    lo, hi = interval["introduced"], interval["fixed"]
    return (() if lo is None else version_key(ecosystem, lo),
            (10**9,) if hi is None else version_key(ecosystem, hi))
