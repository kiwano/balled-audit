import dataclasses
import fcntl
import os
import pwd
import re
import stat
import time

from . import proc, safefs
from .errors import Stop

# 1.1 Config directory [balledaudit/preflight.py]
#
# Refuse to run as root.  The config directory is
# ~/.config/balled-audit, where ~ comes from the password database,
# not $HOME.  It may be a symlink.  Resolve it, and check every
# component of the resolved path, and of the resolved directory
# holding the symlink: each must be owned by root or the running
# user and must not be writable by group or others.  The directory
# itself must have mode 0700 and contain the file SENTINEL holding
# exactly the line "balled-audit config directory".  The tool never
# creates the directory: if the gocryptfs mount is down, the sentinel
# is missing and the run stops.  The files config, state and
# balled.gpg must be regular files owned by the running user, with
# no permissions for group or others.
#

SENTINEL_TEXT = b"balled-audit config directory\n"
PRIVATE_FILES = ("config", "state", "balled.gpg")


def check_components(path, uid):
    ## Every component of the resolved path, from / down.
    parts = [p for p in path.split("/") if p]
    current = "/"
    for part in [""] + parts:
        current = os.path.join(current, part) if part else "/"
        st = os.lstat(current)
        if stat.S_ISLNK(st.st_mode):
            raise Stop(f"{current} is a symlink after resolving")
        if st.st_uid not in (0, uid):
            raise Stop(f"{current} is owned by uid {st.st_uid}")
        if st.st_mode & 0o022:
            raise Stop(f"{current} is writable by group or others")


def config_dir(link=None):
    ## Check the config directory; return (resolved path, dir fd).
    ## link is for tests only; the command line never sets it.
    uid = os.geteuid()
    if uid == 0:
        raise Stop("refusing to run as root")
    if link is None:
        home = pwd.getpwuid(uid).pw_dir
        link = os.path.join(home, ".config", "balled-audit")
    try:
        real = os.path.realpath(link, strict=True)
        holder = os.path.realpath(os.path.dirname(link), strict=True)
    except OSError as e:
        raise Stop(f"config directory {link}: {e.strerror}")
    check_components(holder, uid)
    check_components(real, uid)
    st = os.lstat(real)
    if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o700:
        raise Stop(f"{real} must be a directory with mode 0700")
    fd = safefs.open_dir(real)
    if not safefs.exists(fd, "SENTINEL"):
        raise Stop(f"no SENTINEL in {real}: is the gocryptfs mount up?")
    if safefs.read_file(fd, "SENTINEL") != SENTINEL_TEXT:
        raise Stop(f"{real}/SENTINEL has the wrong contents")
    for name in PRIVATE_FILES:
        try:
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            raise Stop(f"{real}/{name} is missing")
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != uid or
                st.st_mode & 0o077):
            raise Stop(f"{real}/{name} must be a regular file owned by "
                       f"you with no group or other permissions")
    return real, fd


# 1.2 Lock [balledaudit/preflight.py]
#
# Take an exclusive, non-blocking flock on the file "lock" in the
# config directory.  If another run holds it, stop.
#


def lock(dir_fd):
    ## Return the lock's file descriptor; keep it open for the run.
    fd = os.open("lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600,
                 dir_fd=dir_fd)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise Stop("another balled-audit run holds the lock")
    return fd


# 1.3 Config file [balledaudit/preflight.py]
#
# The file "config" in the config directory, in ASCII.  The first
# line is "balled-audit-config 1".  Every other line is blank, a
# comment starting with "#", or a key and a value separated by one
# space.  Keys:
#   key_fingerprint  the signing key: 40 upper-case hex digits
#   gnupg_home       absolute path of kris's GnuPG home
#   repo_dir         absolute path of the live repository
#   staging_dir      absolute path of Claude's staging directory
#   url_prefix       what every Vcs-Git URL must start with; it
#                    starts with https:// (file:// is accepted for
#                    tests) and ends with "/"
#   debian_lists     absolute path of apt's lists directory
#   debian_prefix    file name prefix of the Debian lists in it
#   collision_ok     a package name allowed to share a Debian name
# collision_ok is optional and may repeat; the others are required
# and may appear once.  Anything else stops the run.
#

REQUIRED = ("key_fingerprint", "gnupg_home", "repo_dir", "staging_dir",
            "url_prefix", "debian_lists", "debian_prefix")
PATH_KEYS = ("gnupg_home", "repo_dir", "staging_dir", "debian_lists")
NAME = re.compile(r"[a-z0-9][a-z0-9+.-]+\Z")


@dataclasses.dataclass
class Config:
    key_fingerprint: str
    gnupg_home: str
    repo_dir: str
    staging_dir: str
    url_prefix: str
    debian_lists: str
    debian_prefix: str
    collision_ok: frozenset
    ## Set by main: the resolved config directory.
    config_dir: str = ""


def read_config(dir_fd):
    try:
        text = safefs.read_file(dir_fd, "config").decode("ascii")
    except UnicodeDecodeError:
        raise Stop("config is not ASCII")
    lines = text.split("\n")
    if lines[0] != "balled-audit-config 1":
        raise Stop("config: first line must be 'balled-audit-config 1'")
    values = {}
    collision_ok = set()
    for n, line in enumerate(lines[1:], 2):
        if line == "" or line.startswith("#"):
            continue
        key, sep, value = line.partition(" ")
        if not sep or not value or " " in value:
            raise Stop(f"config line {n}: expected 'key value'")
        if key == "collision_ok":
            if not NAME.match(value):
                raise Stop(f"config line {n}: bad package name")
            collision_ok.add(value)
        elif key in REQUIRED:
            if key in values:
                raise Stop(f"config line {n}: {key} repeated")
            values[key] = value
        else:
            raise Stop(f"config line {n}: unknown key {key}")
    for key in REQUIRED:
        if key not in values:
            raise Stop(f"config: {key} missing")
    if not re.fullmatch(r"[0-9A-F]{40}", values["key_fingerprint"]):
        raise Stop("config: key_fingerprint must be 40 upper-case hex")
    for key in PATH_KEYS:
        p = values[key]
        if not p.startswith("/") or os.path.normpath(p) != p:
            raise Stop(f"config: {key} must be a normalised absolute path")
    url = values["url_prefix"]
    if (not re.fullmatch(r"(https://|file:///)[A-Za-z0-9._~/-]*/", url)
            or "/../" in url or "/./" in url):
        raise Stop("config: url_prefix must be https://... or file:///... "
                   "and end with /")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", values["debian_prefix"]):
        raise Stop("config: bad debian_prefix")
    return Config(collision_ok=frozenset(collision_ok), **values)


# 1.4 Running user [balledaudit/preflight.py]
#
# Refuse to run as the owner of repo_dir, that is, as claude.
#


def check_user(cfg):
    st = os.stat(cfg.repo_dir)
    if st.st_uid == os.geteuid():
        raise Stop("refusing to run as the owner of repo_dir")


# 1.5 Hardlink protection [balledaudit/preflight.py]
#
# /proc/sys/fs/protected_hardlinks must be 1, so that Claude can't
# hardlink kris's files into directories Claude owns.
#


def check_hardlinks():
    with open("/proc/sys/fs/protected_hardlinks") as f:
        if f.read().strip() != "1":
            raise Stop("fs.protected_hardlinks is not 1")


# 1.6 Programs [balledaudit/preflight.py]
#
# External programs are run by absolute path from /usr/bin, never
# through $PATH: dpkg-deb, apt-ftparchive, git, delta, less, gpg and
# gpgv.  Each must exist and be executable.
#

PROGRAMS = {name: "/usr/bin/" + name for name in
            ("dpkg-deb", "apt-ftparchive", "git", "delta", "less", "gpg",
             "gpgv")}


def check_programs():
    for path in PROGRAMS.values():
        if not os.access(path, os.X_OK):
            raise Stop(f"{path} is missing or not executable")


# 1.7 Signing key [balledaudit/preflight.py]
#
# gnupg_home must hold the secret key with key_fingerprint, able to
# sign, not revoked and not expired.  Its expiry, if any, limits
# Valid-Until (7.2).
#


def check_key(cfg):
    ## Return the key's expiry as a Unix time, or None.
    _, out = proc.run([PROGRAMS["gpg"], "--homedir", cfg.gnupg_home,
                       "--batch", "--with-colons", "--fixed-list-mode",
                       "--list-secret-keys", cfg.key_fingerprint],
                      ok=(0, 2))
    record = None
    found = None
    for line in out.decode("utf-8", "replace").split("\n"):
        fields = line.split(":")
        if fields[0] in ("sec", "ssb"):
            record = fields
        elif (fields[0] == "fpr" and record is not None and
              len(fields) > 9 and fields[9] == cfg.key_fingerprint):
            found = record
    if found is None:
        raise Stop(f"secret key {cfg.key_fingerprint} not in "
                   f"{cfg.gnupg_home}")
    if found[1] in ("e", "r", "i", "d", "n"):
        raise Stop(f"signing key validity is '{found[1]}' (expired, "
                   f"revoked or otherwise unusable)")
    if "s" not in found[11].lower():
        raise Stop("the key can't sign")
    expiry = int(found[6]) if found[6] else None
    if expiry is not None and expiry <= time.time():
        raise Stop("the signing key has expired")
    return expiry


# 1.8 Own code [balledaudit/preflight.py]
#
# Resolve the directory holding the balledaudit modules and check
# every component of its path as in 1.1.  Everything inside it, at
# any depth, must be owned by root or the running user, must not be
# writable by group or others, and must not be a symlink.  This
# holds for a reviewed checkout run in place and for the installed
# package (0.3).
#


def check_code(top=None):
    ## Python reads an existing __pycache__ even under -B, so it is
    ## checked like everything else here.  top is for tests only.
    uid = os.geteuid()
    if top is None:
        top = os.path.dirname(os.path.realpath(__file__))
    check_components(top, uid)
    for dirpath, dirnames, filenames in os.walk(top):
        for name in dirnames + filenames:
            path = os.path.join(dirpath, name)
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode):
                raise Stop(f"{path} is a symlink")
            if st.st_uid not in (0, uid):
                raise Stop(f"{path} is owned by uid {st.st_uid}")
            if st.st_mode & 0o022:
                raise Stop(f"{path} is writable by group or others")
