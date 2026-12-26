import hashlib
import os
import re

from . import deb822
from .display import safe
from .errors import Reject

# 5.5 Deb matches commit [balledaudit/manifest.py]
#
# The commit's tree must contain balled-manifest (5.5.1).  The deb's
# data members must be exactly the manifest's data files, with the
# same contents and modes, plus the directories above them and no
# other directories.  Its control members must be exactly the
# manifest's control files, plus, optionally, md5sums, which must
# then list each data file's MD5 and nothing else.  Every control
# member but "control" must equal its repository file.  The deb's
# control file must have the same fields as the repository's, plus
# Git-Commit, equal to the commit, and optionally Installed-Size.
#

## Fields the deb's control file may add to the repository's.
GENERATED = ("Git-Commit", "Installed-Size")


def check_match(change, deb, files, manifest):
    ## files: {path bytes: contents} of the commit's tree.
    ## manifest: the result of parse() on balled-manifest.
    control_map, data_map = manifest
    tree = {p.decode("utf-8"): d for p, d in files.items()}

    ## Control members.
    extra = set(deb.control_files) - set(control_map) - {"md5sums"}
    if extra:
        raise Reject("control members not in the manifest: " +
                     safe(" ".join(sorted(extra))))
    for member, repo_path in control_map.items():
        if repo_path not in tree:
            raise Reject(f"manifest names {repo_path}, not in the tree")
        if member not in deb.control_files:
            raise Reject(f"control member {member} missing from the deb")
        mode, data = deb.control_files[member]
        want = 0o755 if member in SCRIPTS else 0o644
        if mode != want:
            raise Reject(f"control member {member} has mode {mode:o}")
        if member == "control":
            check_control_fields(change, deb, tree[repo_path])
        elif data != tree[repo_path]:
            raise Reject(f"control member {member} differs from "
                         f"{repo_path}")

    ## Data files.
    if set(deb.data_files) != set(data_map):
        diff = set(deb.data_files) ^ set(data_map)
        raise Reject("data files differ from the manifest: " +
                     safe(" ".join(sorted(diff))))
    for path, (mode, repo_path) in data_map.items():
        if repo_path not in tree:
            raise Reject(f"manifest names {repo_path}, not in the tree")
        dmode, data = deb.data_files[path]
        if dmode != mode:
            raise Reject(f"{path}: mode {dmode:o}, manifest says {mode:o}")
        if data != tree[repo_path]:
            raise Reject(f"{path} differs from {repo_path}")

    ## Directories: exactly the parents of the data files.
    parents = set()
    for path in data_map:
        d = os.path.dirname(path)
        while d != "/":
            parents.add(d)
            d = os.path.dirname(d)
    if deb.data_dirs != parents:
        raise Reject("directories in the deb aren't exactly the parents "
                     "of its files: " +
                     safe(" ".join(sorted(deb.data_dirs ^ parents))))

    ## md5sums, if present.
    if "md5sums" in deb.control_files:
        check_md5sums(deb)


def check_control_fields(change, deb, repo_control):
    try:
        want = deb822.parse_one(repo_control.decode("utf-8"))
    except (UnicodeDecodeError, deb822.ParseError) as e:
        raise Reject(f"repository control file doesn't parse: {e}")
    got = {k: v for k, v in deb.control.items() if k not in GENERATED}
    if got != want:
        names = set(got) ^ set(want)
        names |= {k for k in got if k in want and got[k] != want[k]}
        raise Reject("control fields differ from the repository: " +
                     safe(" ".join(sorted(names))))
    if deb.control.get("Git-Commit") != change.commit:
        raise Reject("Git-Commit doesn't match")
    size = deb.control.get("Installed-Size")
    if size is not None and not re.fullmatch(r"[0-9]+", size):
        raise Reject("Installed-Size is not a number")


def check_md5sums(deb):
    _, data = deb.control_files["md5sums"]
    listed = {}
    for line in data.decode("utf-8", "replace").split("\n"):
        if not line:
            continue
        m = re.fullmatch(r"([0-9a-f]{32})  (\S+)", line)
        if not m or "/" + m.group(2) in listed:
            raise Reject("md5sums: bad or repeated line")
        listed["/" + m.group(2)] = m.group(1)
    if set(listed) != set(deb.data_files):
        raise Reject("md5sums doesn't list exactly the data files")
    for path, md5 in listed.items():
        if hashlib.md5(deb.data_files[path][1]).hexdigest() != md5:
            raise Reject(f"md5sums: wrong MD5 for {path}")


# 5.5.1 Manifest format [balledaudit/manifest.py]
#
# The file balled-manifest at the top of the package's repository,
# in ASCII.  The first line is "balled-manifest 1".  Every other line
# is blank or one of:
#   control <member> <repository path>
#   data <mode> <install path> <repository path>
# <member> is one of control, conffiles, preinst, postinst, prerm,
# postrm, config, templates, triggers, and "control" is required.
# Maintainer scripts (preinst, postinst, prerm, postrm, config) have
# mode 0755 in the deb, the others 0644.  <mode> is 0644 or 0755.
# <install path> is absolute.  Paths have no spaces, no empty
# components and no "." or ".." components.  Each member and install
# path appears once.
#

MEMBERS = ("control", "conffiles", "preinst", "postinst", "prerm",
           "postrm", "config", "templates", "triggers")
SCRIPTS = ("preinst", "postinst", "prerm", "postrm", "config")
MODES = {"0644": 0o644, "0755": 0o755}


def check_path(path, absolute):
    parts = path.split("/")
    if absolute:
        if parts[0] != "":
            return False
        parts = parts[1:]
    elif path.startswith("/"):
        return False
    return all(p not in ("", ".", "..") for p in parts) and \
        re.fullmatch(r"[!-~]+", path) is not None


def parse(data):
    ## Return ({member: repo path}, {install path: (mode, repo path)}).
    try:
        lines = data.decode("ascii").split("\n")
    except UnicodeDecodeError:
        raise Reject("balled-manifest is not ASCII")
    if lines[-1] == "":
        lines.pop()
    if not lines or lines[0] != "balled-manifest 1":
        raise Reject("balled-manifest: first line must be "
                     "'balled-manifest 1'")
    control = {}
    files = {}
    for n, line in enumerate(lines[1:], 2):
        if line == "":
            continue
        parts = line.split(" ")
        if (len(parts) == 3 and parts[0] == "control" and
                parts[1] in MEMBERS and check_path(parts[2], False)):
            if parts[1] in control:
                raise Reject(f"balled-manifest line {n}: member repeated")
            control[parts[1]] = parts[2]
        elif (len(parts) == 4 and parts[0] == "data" and
              parts[1] in MODES and check_path(parts[2], True) and
              check_path(parts[3], False)):
            if parts[2] in files:
                raise Reject(f"balled-manifest line {n}: path repeated")
            files[parts[2]] = (MODES[parts[1]], parts[3])
        else:
            raise Reject(f"balled-manifest line {n} doesn't parse")
    if "control" not in control:
        raise Reject("balled-manifest has no control line")
    return control, files
