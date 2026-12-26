# 12.3 Subprocesses [balledaudit/proc.py]
#
# Subprocesses get a fixed environment: PATH=/usr/bin:/bin,
# LC_ALL=C.UTF-8, HOME from the password database, and only TERM,
# COLUMNS, LINES, LESS, GPG_TTY, DISPLAY, WAYLAND_DISPLAY,
# XDG_RUNTIME_DIR and DBUS_SESSION_BUS_ADDRESS from the caller.
# Output that is captured is limited in size; exceeding the limit is
# an error.
#

import os
import pwd
import subprocess

from .errors import Stop

PASS_THROUGH = ("TERM", "COLUMNS", "LINES", "LESS", "GPG_TTY", "DISPLAY",
                "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR",
                "DBUS_SESSION_BUS_ADDRESS")

## Default limit on captured output.
LIMIT = 256 * 1024 * 1024


def environment():
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8",
           "HOME": pwd.getpwuid(os.geteuid()).pw_dir}
    for name in PASS_THROUGH:
        if name in os.environ:
            env[name] = os.environ[name]
    return env


def run(argv, input=None, cwd=None, limit=LIMIT, ok=(0,)):
    ## Run argv and return (returncode, stdout bytes).  stderr goes to
    ## the terminal.  A return code outside ok, or more than limit bytes
    ## of output, stops the run.
    p = subprocess.Popen(argv, stdin=subprocess.PIPE if input is not None
                         else subprocess.DEVNULL, stdout=subprocess.PIPE,
                         cwd=cwd, env=environment())
    if input is not None:
        ## Inputs here are small; write them before reading.
        p.stdin.write(input)
        p.stdin.close()
    out = p.stdout.read(limit + 1)
    if len(out) > limit:
        p.kill()
        p.wait()
        raise Stop(f"{argv[0]}: output larger than {limit} bytes")
    p.stdout.close()
    rc = p.wait()
    if rc not in ok:
        raise Stop(f"{' '.join(argv[:3])} ...: exit status {rc}")
    return rc, out


def run_terminal(argv, input=None, cwd=None, ok=(0,)):
    ## Run argv attached to the terminal (pagers, gpg's passphrase
    ## prompt); input, if given, is fed to its stdin.
    p = subprocess.Popen(argv, stdin=subprocess.PIPE if input is not None
                         else None, cwd=cwd, env=environment())
    if input is not None:
        try:
            p.stdin.write(input)
            p.stdin.close()
        except BrokenPipeError:
            ## The pager quit before reading everything.
            pass
    rc = p.wait()
    if rc not in ok:
        raise Stop(f"{' '.join(argv[:3])} ...: exit status {rc}")
    return rc
