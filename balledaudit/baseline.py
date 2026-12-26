import email.utils
import hashlib
import os
import re

from . import deb822
from .display import safe
from .errors import Stop
from .preflight import PROGRAMS
from . import proc

DEB_FILENAME = re.compile(
    r"pool/([a-z0-9][a-z0-9+.-]+)_([0-9][A-Za-z0-9.+~-]*)_all\.deb\Z")

# 3.1 Signed index [balledaudit/baseline.py]
#
# If the snapshot has an InRelease, verify it with gpgv against
# balled.gpg in the config directory.  Exactly one signature, made
# by key_fingerprint, must be valid.  Use the signed text that gpgv
# outputs, never the file as it stands.  The text's SHA256 entry for
# Packages must match the snapshot's Packages, and Release must list
# no other file.  Report the time left before Valid-Until.  An
# expired Valid-Until is reported but doesn't stop the run, since
# renewing it is one of the tool's jobs.
#


def verify(cfg, data, work):
    ## Verify clearsigned data with gpgv; return the signed text.
    ## work is a private directory for gpgv's input and output.
    n = 0
    while os.path.exists(os.path.join(work, f"verify{n}.in")):
        n += 1
    src = os.path.join(work, f"verify{n}.in")
    out = os.path.join(work, f"verify{n}.out")
    with open(src, "xb") as f:
        f.write(data)
    keyring = os.path.join(cfg.config_dir, "balled.gpg")
    rc, status = proc.run([PROGRAMS["gpgv"], "--keyring", keyring,
                           "--status-fd", "1", "--output", out, src],
                          ok=(0, 1, 2))
    valid = []
    for line in status.decode("ascii", "replace").split("\n"):
        fields = line.split(" ")
        if fields[:2] == ["[GNUPG:]", "VALIDSIG"]:
            valid.append(fields[2])
        if fields[:2] in (["[GNUPG:]", "BADSIG"], ["[GNUPG:]", "ERRSIG"]):
            raise Stop("InRelease: a signature is bad or can't be checked")
    if rc != 0 or valid != [cfg.key_fingerprint]:
        raise Stop("InRelease: no single valid signature by the "
                   "signing key")
    with open(out, "rb") as f:
        return f.read()


def release_sha256(text):
    ## Return {file name: (sha256, size)} from a Release text (str).
    fields = deb822.parse_one(text)
    entries = {}
    for line in fields.get("SHA256", "").split("\n")[1:]:
        parts = line.split()
        if (len(parts) != 3 or not re.fullmatch(r"[0-9a-f]{64}", parts[0])
                or not parts[1].isdigit()):
            raise Stop("Release: bad SHA256 line")
        if parts[2] in entries:
            raise Stop("Release: file listed twice")
        entries[parts[2]] = (parts[0], int(parts[1]))
    return fields, entries


def read_signed(cfg, snap):
    ## Return (stanzas by package name, Valid-Until as a datetime or
    ## None) for the signed repository; ({}, None) if there's none.
    if not snap.has("InRelease"):
        return None, None
    text = verify(cfg, snap.read("InRelease"), snap.path)
    try:
        fields, entries = release_sha256(text.decode("utf-8"))
    except (UnicodeDecodeError, deb822.ParseError) as e:
        raise Stop(f"signed Release doesn't parse: {e}")
    if set(entries) != {"Packages"}:
        raise Stop("signed Release must list Packages and nothing else")
    if not snap.has("Packages"):
        raise Stop("InRelease exists but Packages is missing")
    if snap.sha256["Packages"] != entries["Packages"][0]:
        raise Stop("Packages doesn't match the signed Release")
    try:
        stanzas = deb822.parse_stanzas(snap.read("Packages").decode("utf-8"))
    except (UnicodeDecodeError, deb822.ParseError) as e:
        raise Stop(f"signed Packages doesn't parse: {e}")
    by_name = {}
    for s in stanzas:
        name = s.get("Package")
        if name is None or name in by_name:
            raise Stop("signed Packages: missing or repeated Package")
        by_name[name] = s
    valid_until = None
    if "Valid-Until" in fields:
        valid_until = email.utils.parsedate_to_datetime(fields["Valid-Until"])
    return by_name, valid_until


# 3.2 Agreement with the state file [balledaudit/baseline.py]
#
# The signed Packages and the state file must list the same
# packages, with the same versions and deb SHA256s.  With no
# InRelease, the state file must list no packages: a first run.
#


def check_state(signed, state):
    if signed is None:
        if state:
            raise Stop("no InRelease, but the state file lists packages")
        return
    if set(signed) != set(state):
        raise Stop("signed Packages and the state file list different "
                   "packages: " + safe(" ".join(sorted(set(signed) ^
                                                     set(state)))))
    for name, entry in state.items():
        s = signed[name]
        if (s.get("Version") != entry.version or
                s.get("SHA256") != entry.sha256):
            raise Stop(f"{name}: signed Packages and the state file "
                       f"disagree")


# 3.3 Pool is append-only [balledaudit/baseline.py]
#
# Every deb the signed Packages names must be in the snapshot with
# the SHA256 Packages gives, under a file name of the form in 4.1.
#


def signed_filenames(signed):
    ## The pool files the signed Packages names, validated.
    names = []
    for name, s in (signed or {}).items():
        m = DEB_FILENAME.match(s.get("Filename", ""))
        if not m or m.group(1) != name or m.group(2) != s.get("Version"):
            raise Stop(f"{name}: bad Filename in signed Packages")
        names.append(s["Filename"])
    return names


def check_pool(signed, snap):
    for name, s in (signed or {}).items():
        if snap.sha256[s["Filename"]] != s.get("SHA256"):
            raise Stop(f"{name}: {s['Filename']} has changed since it "
                       f"was signed")
