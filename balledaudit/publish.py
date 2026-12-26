# 10.2 Order [balledaudit/publish.py]
#
# Write Packages, then Release, then InRelease, each with mode 0664
# so that unison, running as claude, can read them.
#

import os

from . import safefs


def write(cfg, packages, release, inrelease):
    fd = safefs.open_dir(cfg.repo_dir)
    try:
        safefs.write_file(fd, "Packages", packages, 0o664)
        safefs.write_file(fd, "Release", release, 0o664)
        safefs.write_file(fd, "InRelease", inrelease, 0o664)
    finally:
        os.close(fd)
