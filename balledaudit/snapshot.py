import hashlib
import os
import shutil
import tempfile

from . import safefs
from .errors import Stop


class Snapshot:
    ## The private working directory and what was copied into it.

    def __init__(self, config_dir):
        work = os.path.join(config_dir, "work")
        if not os.path.isdir(work):
            os.mkdir(work, 0o700)
        self.path = tempfile.mkdtemp(dir=work)
        os.mkdir(os.path.join(self.path, "pool"), 0o700)
        self.sha256 = {}

    def has(self, rel):
        return rel in self.sha256

    def read(self, rel):
        with open(os.path.join(self.path, rel), "rb") as f:
            return f.read()

    def file(self, rel):
        return os.path.join(self.path, rel)

    def remove(self):
        shutil.rmtree(self.path, ignore_errors=True)

    def _store(self, rel, data):
        ## O_EXCL: each file is copied once.
        fd = os.open(os.path.join(self.path, rel),
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        self.sha256[rel] = hashlib.sha256(data).hexdigest()


# 2.2 What is copied [balledaudit/snapshot.py]
#
# From repo_dir: InRelease and Packages, if present.  From
# staging_dir: proposal, if present.  From repo_dir/pool: every deb
# that the signed Packages names (3.3) or the proposal adds (4.1).
# A deb that is named but missing stops the run.  The snapshot
# records each file's SHA256.
#


def copy_index(cfg, snap):
    repo = safefs.open_dir(cfg.repo_dir)
    try:
        for name in ("InRelease", "Packages"):
            if safefs.exists(repo, name):
                snap._store(name, safefs.read_file(repo, name))
    finally:
        os.close(repo)
    staging = safefs.open_dir(cfg.staging_dir)
    try:
        if safefs.exists(staging, "proposal"):
            snap._store("proposal", safefs.read_file(staging, "proposal"))
    finally:
        os.close(staging)


def copy_debs(cfg, snap, filenames):
    ## filenames: "pool/<name>_<version>_all.deb", already validated
    ## against the pattern in 4.1 by the caller.
    pool = safefs.open_dir(cfg.repo_dir + "/pool")
    try:
        for rel in sorted(set(filenames)):
            base = rel[len("pool/"):]
            if not safefs.exists(pool, base):
                raise Stop(f"{rel} is named but missing from the pool")
            snap._store(rel, safefs.read_file(pool, base))
    finally:
        os.close(pool)
