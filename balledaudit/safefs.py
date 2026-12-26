# 2.1 Safe reading [balledaudit/safefs.py]
#
# Directories are opened one path component at a time from /, each
# with O_NOFOLLOW and O_DIRECTORY.  Files are opened relative to
# their directory with O_NOFOLLOW and O_NONBLOCK, and must be
# regular files no larger than 64 MiB.
#

import os
import secrets
import stat

from .errors import Stop

MAX_FILE = 64 * 1024 * 1024


def check_name(name):
    ## A single path component, never "", "." or "..".
    if not name or "/" in name or name in (".", ".."):
        raise Stop(f"bad file name {name!r}")


def open_dir(path):
    ## Return a file descriptor for the directory at the absolute path,
    ## following no symlinks on the way.
    if not path.startswith("/"):
        raise Stop(f"not an absolute path: {path}")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.split("/"):
            if part in ("", "."):
                continue
            if part == "..":
                raise Stop(f"'..' in path: {path}")
            try:
                new = os.open(part, os.O_RDONLY | os.O_DIRECTORY |
                              os.O_NOFOLLOW, dir_fd=fd)
            except OSError as e:
                raise Stop(f"can't open directory {path}: {e.strerror} "
                           f"(at {part})")
            os.close(fd)
            fd = new
    except BaseException:
        os.close(fd)
        raise
    return fd


def exists(dir_fd, name):
    check_name(name)
    try:
        os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def read_file(dir_fd, name, limit=MAX_FILE):
    ## Read a regular file in the directory, following no symlink.
    check_name(name)
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                     dir_fd=dir_fd)
    except OSError as e:
        raise Stop(f"can't open {name}: {e.strerror}")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Stop(f"{name} is not a regular file")
        if st.st_size > limit:
            raise Stop(f"{name} is larger than {limit} bytes")
        chunks = []
        size = 0
        while True:
            chunk = os.read(fd, 1 << 20)
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                raise Stop(f"{name} is larger than {limit} bytes")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


# 10.1 Safe writing [balledaudit/safefs.py]
#
# Open the directory as in 2.1.  Create a temporary file under a
# random name with O_CREAT, O_EXCL and O_NOFOLLOW, write it, set its
# mode through the open file, fsync it, rename it into place, and
# fsync the directory.  Never chmod or chown by path.
#


def write_file(dir_fd, name, data, mode):
    ## Atomically replace name in the directory with data.
    check_name(name)
    tmp = ".balled-audit-" + secrets.token_hex(8)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600, dir_fd=dir_fd)
    try:
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            view = view[n:]
        os.fchmod(fd, mode)
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        os.unlink(tmp, dir_fd=dir_fd)
        raise
    os.close(fd)
    os.rename(tmp, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    os.fsync(dir_fd)
