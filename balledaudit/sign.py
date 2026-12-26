# 9.1 Signing [balledaudit/sign.py]
#
# Run gpg with --homedir gnupg_home, --local-user key_fingerprint
# followed by "!" (that key exactly), and --clearsign, writing to a
# new file in the working directory.  gpg asks for the passphrase.
# Verify the result as in 3.1; the signed text must equal Release
# byte for byte.
#

import os

from . import proc
from .baseline import verify
from .errors import Stop
from .preflight import PROGRAMS


def sign(cfg, snap, release):
    src = os.path.join(snap.path, "Release.to-sign")
    out = os.path.join(snap.path, "InRelease.signed")
    with open(src, "xb") as f:
        f.write(release)
    if os.isatty(0):
        os.environ["GPG_TTY"] = os.ttyname(0)
    proc.run_terminal([PROGRAMS["gpg"], "--homedir", cfg.gnupg_home,
                       "--local-user", cfg.key_fingerprint + "!",
                       "--digest-algo", "SHA512", "--clearsign",
                       "--output", out, src])
    with open(out, "rb") as f:
        inrelease = f.read()
    if verify(cfg, inrelease, snap.path) != release:
        raise Stop("the signed text differs from Release")
    return inrelease
