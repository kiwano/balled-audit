import dataclasses
import os
import re

import apt_pkg

from .baseline import DEB_FILENAME
from .display import safe
from .errors import Stop

apt_pkg.init_system()

NAME = re.compile(r"[a-z0-9][a-z0-9+.-]+\Z")

## Kinds of change.
UNCHANGED, ADD, UPGRADE, REMOVE = "unchanged", "add", "upgrade", "remove"
## Statuses (6.1).
UNREVIEWED, APPROVED, REJECTED, DEFERRED, FAILED = (
    "unreviewed", "approved", "rejected", "deferred", "FAILED")


@dataclasses.dataclass
class Change:
    name: str
    kind: str
    old: object = None          ## state.Entry or None
    filename: str = ""          ## "pool/..." for ADD and UPGRADE
    version: str = ""
    sha256: str = ""
    status: str = UNREVIEWED
    reasons: list = dataclasses.field(default_factory=list)
    notes: list = dataclasses.field(default_factory=list)
    ## Filled in by the checks (5).
    deb: object = None
    commit: str = ""
    url: str = ""
    mirror: object = None
    flags: list = dataclasses.field(default_factory=list)
    diff_seen: bool = False

    def fail(self, reason):
        self.status = FAILED
        self.reasons.append(reason)


# 4.1 Proposal format [balledaudit/changes.py]
#
# staging_dir/proposal, in ASCII.  The first line is
# "balled-proposal 1".  Every other line is blank or one of:
#   add pool/<name>_<version>_all.deb
#   remove <name>
# <name> matches [a-z0-9][a-z0-9+.-]+ and <version> matches
# [0-9][A-Za-z0-9.+~-]*, so an epoch (":") can't appear.  A missing
# proposal means no changes: a refresh run that renews Valid-Until.
# These stop the run: a line that doesn't parse, a name on more than
# one line, and a remove for a name the state file doesn't list.
#


def parse_proposal(data, state):
    ## Return a list of (op, name, filename, version); filename and
    ## version are "" for a remove.
    if data is None:
        return []
    try:
        lines = data.decode("ascii").split("\n")
    except UnicodeDecodeError:
        raise Stop("proposal is not ASCII")
    if lines[-1] == "":
        lines.pop()
    if not lines or lines[0] != "balled-proposal 1":
        raise Stop("proposal: first line must be 'balled-proposal 1'")
    ops = []
    seen = set()
    for n, line in enumerate(lines[1:], 2):
        if line == "":
            continue
        parts = line.split(" ")
        if len(parts) == 2 and parts[0] == "add":
            m = DEB_FILENAME.match(parts[1])
            if not m:
                raise Stop(f"proposal line {n}: bad deb file name")
            op = ("add", m.group(1), parts[1], m.group(2))
        elif len(parts) == 2 and parts[0] == "remove":
            if not NAME.match(parts[1]):
                raise Stop(f"proposal line {n}: bad package name")
            if parts[1] not in state:
                raise Stop(f"proposal line {n}: removing {parts[1]}, "
                           f"which isn't in the repository")
            op = ("remove", parts[1], "", "")
        else:
            raise Stop(f"proposal line {n} doesn't parse: {safe(line)}")
        if op[1] in seen:
            raise Stop(f"proposal line {n}: {op[1]} named again")
        seen.add(op[1])
        ops.append(op)
    return ops


# 4.2 Classification and early rejection [balledaudit/changes.py]
#
# Each package is unchanged, added, upgraded or removed.  An add at
# the approved version and SHA256 is unchanged.  These mark the
# package FAILED, with the reason:
#  - an add whose version is lower than the approved one;
#  - an add at the approved version with a different SHA256;
#  - a name that matches a Debian package name or a name a Debian
#    package provides, unless it's listed in collision_ok;
#  - the same for each name the deb's Provides field lists (checked
#    after 5.1).
# Debian names come from the files in debian_lists whose names start
# with debian_prefix and end with "_Packages".
#


def debian_names(cfg):
    ## Package names and provided names in the Debian apt lists.
    names = set()
    files = [f for f in sorted(os.listdir(cfg.debian_lists))
             if f.startswith(cfg.debian_prefix) and f.endswith("_Packages")]
    if not files:
        raise Stop(f"no Debian Packages lists in {cfg.debian_lists}")
    for f in files:
        with open(os.path.join(cfg.debian_lists, f), "rb") as fh:
            for line in fh:
                if line.startswith(b"Package: "):
                    names.add(line[9:].strip().decode("ascii", "replace"))
                elif line.startswith(b"Provides: "):
                    names.update(provided(line[10:].decode("ascii",
                                                           "replace")))
    return names


def provided(value):
    ## Names in a Provides value: "a, b (= 1.0), c".
    out = []
    for item in value.split(","):
        item = item.strip()
        if item:
            out.append(item.split(" ")[0].split("(")[0])
    return out


def classify(ops, state, snap, debian, collision_ok):
    changes = {}
    for name, entry in state.items():
        changes[name] = Change(name=name, kind=UNCHANGED, old=entry,
                               version=entry.version, sha256=entry.sha256,
                               commit=entry.commit, url=entry.url)
    for op, name, filename, version in ops:
        if op == "remove":
            changes[name].kind = REMOVE
            continue
        old = state.get(name)
        c = Change(name=name, kind=ADD if old is None else UPGRADE, old=old,
                   filename=filename, version=version,
                   sha256=snap.sha256[filename])
        if old is not None:
            cmp = apt_pkg.version_compare(version, old.version)
            if cmp < 0:
                c.fail(f"downgrade from {old.version}")
            elif cmp == 0 and c.sha256 == old.sha256:
                changes[name].notes.append("proposed again unchanged")
                continue
            elif cmp == 0:
                c.fail("same version as approved, different contents")
        if name in debian and name not in collision_ok:
            c.fail("name collides with a Debian package")
        changes[name] = c
    return [changes[n] for n in sorted(changes)]


def check_provides(change, debian, collision_ok):
    for name in provided(change.deb.control.get("Provides", "")):
        if name in debian and name not in collision_ok:
            change.fail(f"Provides {safe(name)}, a Debian package name")
