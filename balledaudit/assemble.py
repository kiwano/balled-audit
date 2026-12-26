import email.utils
import hashlib
import os
import shutil
import tempfile
import time

from . import deb822, proc
from .baseline import release_sha256
from .changes import ADD, APPROVED, REMOVE, UPGRADE
from .errors import Stop
from .preflight import PROGRAMS
from .state import Entry

# 7.1 New package set [balledaudit/assemble.py]
#
# Start from the state file, and apply the approved additions,
# upgrades and removals.  Everything else stays as it was: an upgrade
# that is rejected, deferred, unreviewed or FAILED keeps the approved
# version, and such a new package stays out.
#


def new_set(state, changes):
    ## Return ({name: Entry}, {name: filename}) for the new repository.
    entries = dict(state)
    for c in changes:
        if c.status != APPROVED:
            continue
        if c.kind == REMOVE:
            del entries[c.name]
        elif c.kind in (ADD, UPGRADE):
            entries[c.name] = Entry(c.name, c.version, c.commit, c.sha256,
                                    c.url)
    return entries


# 7.2 Index files [balledaudit/assemble.py]
#
# Copy the new set's debs from the snapshot into pool/ in a fresh
# directory, and run "apt-ftparchive packages pool" there to make
# Packages.  Check that it lists exactly the new set, with the right
# versions, file names and SHA256s.  Run "apt-ftparchive release"
# with Origin balled.melon.org, Label balled, Suite stable, and a
# ValidTime that sets Valid-Until 90 days from now, or at the signing
# key's expiry if that is sooner.  Check that Release has those
# fields and a Valid-Until no later than intended, and lists
# Packages, with its SHA256, and no other file.  A run with no
# approved changes still does all this, which renews Valid-Until.
#

VALID_DAYS = 90


def valid_until(key_expiry):
    t = time.time() + VALID_DAYS * 86400
    if key_expiry is not None:
        t = min(t, key_expiry)
    return t


def http_date(t):
    return time.strftime("%a, %d %b %Y %H:%M:%S UTC", time.gmtime(t))


def build(snap, entries, until):
    ## Return (Packages bytes, Release bytes, Valid-Until as a Unix
    ## time).
    repo = tempfile.mkdtemp(dir=snap.path, prefix="repo")
    os.mkdir(os.path.join(repo, "pool"))
    for e in entries.values():
        rel = f"pool/{e.name}_{e.version}_all.deb"
        if snap.sha256.get(rel) != e.sha256:
            raise Stop(f"{rel}: not in the snapshot with the approved hash")
        shutil.copyfile(snap.file(rel), os.path.join(repo, rel))
    afa = PROGRAMS["apt-ftparchive"]
    _, packages = proc.run([afa, "packages", "pool"], cwd=repo)
    with open(os.path.join(repo, "Packages"), "wb") as f:
        f.write(packages)

    ## Packages must list exactly the new set.
    stanzas = deb822.parse_stanzas(packages.decode("utf-8"))
    got = {(s.get("Package"), s.get("Version"), s.get("Filename"),
            s.get("SHA256")) for s in stanzas}
    want = {(e.name, e.version, f"pool/{e.name}_{e.version}_all.deb",
             e.sha256) for e in entries.values()}
    if got != want or len(stanzas) != len(entries):
        raise Stop("apt-ftparchive's Packages doesn't match the new set")

    seconds = int(until - time.time())
    if seconds <= 0:
        raise Stop("Valid-Until would be in the past")
    _, release = proc.run([
        afa,
        "-o", "APT::FTPArchive::Release::Origin=balled.melon.org",
        "-o", "APT::FTPArchive::Release::Label=balled",
        "-o", "APT::FTPArchive::Release::Suite=stable",
        "-o", f"APT::FTPArchive::Release::ValidTime={seconds}",
        "release", "."], cwd=repo)
    fields, files = release_sha256(release.decode("utf-8"))
    if (fields.get("Origin"), fields.get("Label"), fields.get("Suite")) != (
            "balled.melon.org", "balled", "stable"):
        raise Stop("apt-ftparchive's Release lacks Origin, Label or Suite")
    if "Valid-Until" not in fields:
        raise Stop("apt-ftparchive's Release has no Valid-Until")
    release_until = email.utils.parsedate_to_datetime(
        fields["Valid-Until"]).timestamp()
    if release_until > until + 60:
        raise Stop("apt-ftparchive's Valid-Until is later than intended")
    if set(files) != {"Packages"} or files["Packages"] != (
            hashlib.sha256(packages).hexdigest(), len(packages)):
        raise Stop("apt-ftparchive's Release doesn't list Packages alone, "
                   "with its SHA256")
    return packages, release, release_until
