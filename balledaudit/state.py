import dataclasses
import os
import re
import time

from . import proc, safefs
from .errors import Stop
from .preflight import PROGRAMS

# 11.1 State file [balledaudit/state.py]
#
# The file "state" in the config directory, in ASCII.  The first line
# is "balled-audit-state 1".  Every other line is
#   package <name> <version> <commit> <deb SHA256> <Vcs-Git URL>
# with each name once.  It is replaced atomically (10.1), mode 0600.
#

LINE = re.compile(r"package ([a-z0-9][a-z0-9+.-]+) ([0-9][A-Za-z0-9.+~-]*)"
                  r" ([0-9a-f]{40}) ([0-9a-f]{64}) (\S+)\Z")


@dataclasses.dataclass(frozen=True)
class Entry:
    name: str
    version: str
    commit: str
    sha256: str
    url: str


def read_state(dir_fd):
    try:
        text = safefs.read_file(dir_fd, "state").decode("ascii")
    except UnicodeDecodeError:
        raise Stop("state is not ASCII")
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    if not lines or lines[0] != "balled-audit-state 1":
        raise Stop("state: first line must be 'balled-audit-state 1'")
    entries = {}
    for n, line in enumerate(lines[1:], 2):
        m = LINE.match(line)
        if not m:
            raise Stop(f"state line {n} doesn't parse")
        e = Entry(*m.groups())
        if e.name in entries:
            raise Stop(f"state line {n}: {e.name} repeated")
        entries[e.name] = e
    return entries


def write_state(dir_fd, entries):
    lines = ["balled-audit-state 1"]
    for name in sorted(entries):
        e = entries[name]
        lines.append(f"package {e.name} {e.version} {e.commit} {e.sha256} "
                     f"{e.url}")
    safefs.write_file(dir_fd, "state", ("\n".join(lines) + "\n").encode(),
                      0o600)


# 11.2 Log [balledaudit/state.py]
#
# The file "log" in the config directory.  Each decision and each
# signature adds a line, beginning with the UTC time:
#   <time> approve <name> <version> <commit> <deb SHA256>
#   <time> reject <name> <version> <commit> <deb SHA256>
#   <time> remove <name> <version> <commit> <deb SHA256>
#   <time> sign <Release SHA256> valid-until <time>
# Lines are never changed or removed.
#


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def read_log(dir_fd):
    if not safefs.exists(dir_fd, "log"):
        return []
    return safefs.read_file(dir_fd, "log").decode("ascii").split("\n")


def append_log(dir_fd, lines):
    ## Rewrite the log atomically with the new lines added at the end.
    old = b""
    if safefs.exists(dir_fd, "log"):
        old = safefs.read_file(dir_fd, "log")
    new = "".join(f"{now()} {line}\n" for line in lines).encode("ascii")
    safefs.write_file(dir_fd, "log", old + new, 0o600)


def rejected_before(log, sha256):
    ## True if the log records a rejection of the deb with this SHA256.
    for line in log:
        fields = line.split(" ")
        if len(fields) == 6 and fields[1] == "reject" and \
                fields[5] == sha256:
            return True
    return False


# 11.3 History [balledaudit/state.py]
#
# If the config directory is a git repository, commit state and log.
# A failed commit is reported but doesn't undo anything.
#


def commit_history(config_dir, message):
    if not os.path.isdir(os.path.join(config_dir, ".git")):
        return
    git = PROGRAMS["git"]
    try:
        proc.run([git, "-C", config_dir, "add", "state", "log"])
        proc.run([git, "-C", config_dir, "commit", "-q", "-m", message])
    except Stop as e:
        print(f"warning: committing the config history failed: {e}")
