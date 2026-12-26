# 5.1 Deb structure [balledaudit/debs.py]
#
# Read the deb with "dpkg-deb --ctrl-tarfile" and "--fsys-tarfile"
# and parse the tar streams in memory: never extract to disk.
# Members must be regular files or directories, with no absolute
# paths, no ".." components and no duplicates, owned by uid 0 and
# gid 0.  Directories have mode 0755, files 0644 or 0755: no setuid,
# setgid or sticky bits.  The control file must parse (12.2) and
# have:
#   Package and Version matching the file name,
#   Architecture: all,
#   Vcs-Git: url_prefix, then [A-Za-z0-9._-]+, then ".git"; for an
#     upgrade, equal to the URL in the state file,
#   Git-Commit: 40 lower-case hex digits.
#

import dataclasses
import io
import re
import tarfile

from . import deb822, proc
from .display import safe
from .errors import Reject, Stop
from .preflight import PROGRAMS

## Limit on each decompressed tar stream.
TAR_LIMIT = 256 * 1024 * 1024


@dataclasses.dataclass
class Deb:
    ## control_files: {member name: (mode, bytes)}
    ## data_files: {absolute path: (mode, bytes)}
    ## data_dirs: set of absolute paths (not "/")
    control_files: dict
    data_files: dict
    data_dirs: set
    control: dict


def members(tar_bytes, what):
    ## Return (files {name: (mode, bytes)}, dirs set) from a tar stream,
    ## with names normalised to have no leading "./".
    files = {}
    dirs = set()
    try:
        tf = tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:")
        for ti in tf:
            name = ti.name
            if name.startswith("./"):
                name = name[2:]
            name = name.rstrip("/")
            if name in ("", "."):
                if not ti.isdir():
                    raise Reject(f"{what}: root entry isn't a directory")
                continue
            shown = safe(name)
            parts = name.split("/")
            if (name.startswith("/") or ".." in parts or "." in parts or
                    "" in parts):
                raise Reject(f"{what}: bad member name {shown}")
            if name in files or name in dirs:
                raise Reject(f"{what}: duplicate member {shown}")
            if ti.uid != 0 or ti.gid != 0:
                raise Reject(f"{what}: {shown} not owned by uid 0, gid 0")
            mode = ti.mode & 0o7777
            if ti.isdir():
                if mode != 0o755:
                    raise Reject(f"{what}: directory {shown} mode {mode:o}")
                dirs.add(name)
            elif ti.isreg():
                if mode not in (0o644, 0o755):
                    raise Reject(f"{what}: file {shown} mode {mode:o}")
                files[name] = (mode, tf.extractfile(ti).read())
            else:
                raise Reject(f"{what}: {shown} is not a file or directory")
    except (tarfile.TarError, ValueError, OSError, EOFError) as e:
        raise Reject(f"{what}: tar stream doesn't parse: {safe(str(e))}")
    return files, dirs


def read_deb(path):
    try:
        _, ctrl = proc.run([PROGRAMS["dpkg-deb"], "--ctrl-tarfile", path],
                           limit=TAR_LIMIT)
        _, data = proc.run([PROGRAMS["dpkg-deb"], "--fsys-tarfile", path],
                           limit=TAR_LIMIT)
    except Stop as e:
        raise Reject(f"dpkg-deb can't read it: {e}")
    cfiles, cdirs = members(ctrl, "control part")
    if cdirs:
        raise Reject("control part has subdirectories")
    dfiles, ddirs = members(data, "data part")
    if "control" not in cfiles:
        raise Reject("no control file")
    try:
        control = deb822.parse_one(cfiles["control"][1].decode("utf-8"))
    except (UnicodeDecodeError, deb822.ParseError) as e:
        raise Reject(f"control file doesn't parse: {safe(str(e))}")
    return Deb(control_files=cfiles,
               data_files={"/" + k: v for k, v in dfiles.items()},
               data_dirs={"/" + d for d in ddirs}, control=control)


def check_control(change, deb, cfg):
    ## Set change.commit and change.url from the control file.
    c = deb.control
    if c.get("Package") != change.name or c.get("Version") != change.version:
        raise Reject("Package or Version doesn't match the file name")
    if c.get("Architecture") != "all":
        raise Reject("Architecture is not 'all'")
    url = c.get("Vcs-Git", "")
    if not re.fullmatch(re.escape(cfg.url_prefix) + r"[A-Za-z0-9._-]+\.git",
                        url) or "/.." in url:
        raise Reject(f"Vcs-Git {safe(url)} isn't under url_prefix")
    if change.old is not None and url != change.old.url:
        raise Reject(f"Vcs-Git changed from {change.old.url}")
    commit = c.get("Git-Commit", "")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise Reject("Git-Commit is not 40 lower-case hex digits")
    change.commit = commit
    change.url = url
