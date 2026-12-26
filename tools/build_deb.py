#!/usr/bin/python3 -IB
"""build_deb.py: build a package's deb from one commit of its git
repository, following its balled-manifest (SPEC 5.5.1), so that the
deb passes SPEC 5.5.  This is Claude's side of the workflow: the
audit never trusts this script, it checks the result.

  tools/build_deb.py <git repository> <commit> <pool directory>

Every file comes from the commit's objects, never the working tree.
The control file is the repository's control file plus Git-Commit
and Installed-Size.  md5sums lists every data file.  The deb is
written as <pool>/<name>_<version>_all.deb and never replaces an
existing file: the pool is append-only (SPEC 3.3).
"""

import hashlib
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.realpath(__file__))))

from balledaudit import deb822, manifest  # noqa: E402
from balledaudit.errors import Reject  # noqa: E402


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True,
                          capture_output=True).stdout


def blob(repo, commit, path):
    return git(repo, "cat-file", "blob", f"{commit}:{path}")


def write(root, path, data, mode):
    ## Write root/path (path absolute within the package), creating the
    ## parent directories with mode 0755.
    full = root + path
    parent = os.path.dirname(full)
    todo = []
    while not os.path.isdir(parent):
        todo.append(parent)
        parent = os.path.dirname(parent)
    for d in reversed(todo):
        os.mkdir(d)
        os.chmod(d, 0o755)
    with open(full, "wb") as f:
        f.write(data)
    os.chmod(full, mode)


def build(repo, commit, pool):
    commit = git(repo, "rev-parse", "--verify",
                 f"{commit}^{{commit}}").decode().strip()
    control_map, data_map = manifest.parse(
        blob(repo, commit, "balled-manifest"))
    control_text = blob(repo, commit, control_map["control"])
    fields = deb822.parse_one(control_text.decode("utf-8"))
    name, version = fields["Package"], fields["Version"]
    with tempfile.TemporaryDirectory(prefix="build-deb") as tmp:
        root = os.path.join(tmp, "root")
        os.mkdir(root)
        os.chmod(root, 0o755)
        size = 0
        md5sums = []
        for path in sorted(data_map):
            mode, repo_path = data_map[path]
            data = blob(repo, commit, repo_path)
            write(root, path, data, mode)
            size += (len(data) + 1023) // 1024
            md5sums.append(f"{hashlib.md5(data).hexdigest()}  "
                           f"{path[1:]}\n")
        for member, repo_path in control_map.items():
            if member == "control":
                data = control_text.rstrip(b"\n") + (
                    f"\nGit-Commit: {commit}\n"
                    f"Installed-Size: {size}\n").encode()
            else:
                data = blob(repo, commit, repo_path)
            mode = 0o755 if member in manifest.SCRIPTS else 0o644
            write(root, f"/DEBIAN/{member}", data, mode)
        write(root, "/DEBIAN/md5sums", "".join(md5sums).encode(), 0o644)
        out = os.path.join(tmp, "out.deb")
        subprocess.run(["dpkg-deb", "--root-owner-group", "-Zxz",
                        "--build", root, out], check=True,
                       capture_output=True)
        target = os.path.join(pool, f"{name}_{version}_all.deb")
        os.link(out, target)  # fails if target exists
        os.chmod(target, 0o644)
    return target


def main(argv):
    if len(argv) != 3:
        sys.exit("usage: build_deb.py <git repository> <commit> <pool>")
    try:
        print(build(*argv))
    except (Reject, deb822.ParseError, KeyError) as e:
        sys.exit(f"build_deb.py: {e}")
    except FileExistsError as e:
        sys.exit(f"build_deb.py: {e.filename2 or e.filename} exists; "
                 "the pool is append-only, so bump the version")
    except subprocess.CalledProcessError as e:
        sys.exit(f"build_deb.py: {' '.join(e.cmd)} failed: "
                 f"{e.stderr.decode('ascii', 'replace').strip()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
