import os

from . import proc
from .errors import Reject, Stop
from .preflight import PROGRAMS

EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
BLOB_LIMIT = 64 * 1024 * 1024
LFS = b"version https://git-lfs.github.com/spec/"

# 5.2 Git [balledaudit/gitmirror.py]
#
# Fetch the Vcs-Git repository into a bare mirror,
# mirrors/<name>.git in the config directory, allowing only
# url_prefix's scheme and running no hooks.  Git-Commit must be a
# commit in the mirror.  For an upgrade it must descend from the
# approved commit.  The tree must contain only regular files (modes
# 100644 and 100755): no symlinks and no submodules.  It must not
# contain .gitmodules, any .gitattributes that uses "filter" or
# "export-subst", or any Git LFS pointer.
#


class Mirror:

    def __init__(self, config_dir, name, url_prefix):
        mirrors = os.path.join(config_dir, "mirrors")
        if not os.path.isdir(mirrors):
            os.mkdir(mirrors, 0o700)
        self.path = os.path.join(mirrors, name + ".git")
        self.scheme = url_prefix.split(":", 1)[0]
        if not os.path.isdir(self.path):
            proc.run([PROGRAMS["git"], "init", "-q", "--bare", self.path])

    def argv(self, *args):
        return [PROGRAMS["git"], "-C", self.path,
                "-c", "core.hooksPath=/dev/null",
                "-c", "protocol.allow=never",
                "-c", f"protocol.{self.scheme}.allow=always", *args]

    def git(self, *args, ok=(0,), limit=proc.LIMIT):
        return proc.run(self.argv(*args), ok=ok, limit=limit)

    def fetch(self, url):
        try:
            self.git("fetch", "-q", "--no-tags", "--force", url,
                     "+refs/heads/*:refs/balled/fetched/*")
        except Stop as e:
            raise Reject(f"git fetch failed: {e}")

    def is_commit(self, sha):
        rc, out = self.git("cat-file", "-t", sha, ok=(0, 1, 128))
        return rc == 0 and out == b"commit\n"

    def is_ancestor(self, old, new):
        rc, _ = self.git("merge-base", "--is-ancestor", old, new, ok=(0, 1))
        return rc == 0

    def tree(self, commit):
        ## Return {path bytes: blob sha} for a commit, rejecting anything
        ## but regular files.
        _, out = self.git("ls-tree", "-r", "-z", "--full-tree", commit)
        entries = {}
        for item in out.split(b"\0"):
            if not item:
                continue
            meta, path = item.split(b"\t", 1)
            mode, kind, sha = meta.split(b" ")
            if kind != b"blob" or mode not in (b"100644", b"100755"):
                raise Reject(f"tree entry with mode {mode.decode()} "
                             f"(symlink or submodule)")
            entries[path] = sha.decode("ascii")
        return entries

    def blob(self, sha):
        _, size = self.git("cat-file", "-s", sha)
        if int(size) > BLOB_LIMIT:
            raise Reject("a file in the tree is larger than 64 MiB")
        _, data = self.git("cat-file", "blob", sha, limit=BLOB_LIMIT)
        return data

    def files(self, commit):
        ## Return {path bytes: contents} after the tree checks.
        files = {path: self.blob(sha) for path, sha in
                 self.tree(commit).items()}
        for path, data in files.items():
            base = path.rsplit(b"/", 1)[-1]
            if base == b".gitmodules":
                raise Reject("tree contains .gitmodules")
            if base == b".gitattributes" and (b"filter" in data or
                                              b"export-subst" in data):
                raise Reject(".gitattributes uses filter or export-subst")
            if data.startswith(LFS):
                raise Reject("tree contains a Git LFS pointer")
        return files

    def commits(self, old, new):
        ## Raw commit objects in the range old..new (all of new's
        ## history when old is None).
        spec = [new] if old is None else [f"{old}..{new}"]
        _, out = self.git("rev-list", *spec)
        raws = []
        for sha in out.decode("ascii").split():
            _, raw = self.git("cat-file", "commit", sha)
            raws.append((sha, raw))
        return raws

    def show_log(self, old, new):
        spec = [new] if old is None else [f"{old}..{new}"]
        _, log = self.git("log", "--no-decorate", "--no-color", "--stat",
                          "--format=fuller", *spec)
        proc.run_terminal([PROGRAMS["less"]], input=log)

    def show_diff(self, old, new):
        _, diff = self.git("diff", "--no-ext-diff", "--no-textconv",
                           "--no-color", "-M", old or EMPTY_TREE, new)
        proc.run_terminal([PROGRAMS["delta"], "--side-by-side",
                           "--line-numbers", "--paging=always"], input=diff)

# 11.4 Pins [balledaudit/gitmirror.py]
#
# For each approved commit, create refs/balled/approved/<commit> in
# its mirror, so that git never discards it.
#

    def pin(self, commit):
        self.git("update-ref", f"refs/balled/approved/{commit}", commit)
