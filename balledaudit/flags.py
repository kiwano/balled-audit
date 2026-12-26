# 5.6 Risk flags [balledaudit/flags.py]
#
# Flags draw the reviewer's attention to:
#  - each maintainer script present;
#  - data files under sensitive paths (the list is in the code);
#  - relationship fields (Depends, Pre-Depends, Recommends, Suggests,
#    Enhances, Provides, Replaces, Breaks, Conflicts) that differ from
#    the approved version, or that a new package has;
#  - runs of 200 or more base64 characters, or of 128 or more hex
#    digits;
#  - decoding commands anywhere: base64 -d, base64 --decode, xxd -r,
#    openssl enc;
#  - downloading or compiling in maintainer scripts: curl, wget, pip,
#    py3compile, gcc, cc, make.
#

import re

from .manifest import SCRIPTS

SENSITIVE = (
    "/boot/", "/root/", "/sbin/", "/usr/sbin/",
    "/etc/apt/", "/etc/sudoers", "/etc/sudoers.d/", "/etc/pam.d/",
    "/etc/security/", "/etc/ld.so.", "/etc/profile", "/etc/profile.d/",
    "/etc/bash.bashrc", "/etc/environment", "/etc/ssh/", "/etc/init.d/",
    "/etc/cron", "/etc/systemd/", "/lib/systemd/", "/usr/lib/systemd/",
    "/etc/udev/", "/lib/udev/", "/usr/lib/udev/", "/etc/modprobe.d/",
    "/etc/modules-load.d/", "/etc/sysctl.d/", "/etc/dpkg/",
    "/etc/kernel/", "/etc/logrotate.d/", "/usr/lib/tmpfiles.d/",
    "/etc/polkit-1/", "/usr/share/polkit-1/", "/etc/X11/Xsession.d/",
)
RELATIONS = ("Depends", "Pre-Depends", "Recommends", "Suggests",
             "Enhances", "Provides", "Replaces", "Breaks", "Conflicts")
BASE64 = re.compile(rb"[A-Za-z0-9+/]{200,}")
HEX = re.compile(rb"[0-9A-Fa-f]{128,}")
DECODE = re.compile(rb"base64\s+(-d|--decode)|xxd\s+-r|openssl\s+enc")
FETCH = re.compile(rb"\b(curl|wget|pip3?|py3compile|gcc|cc|make)\b")


def flags(change, deb, old_stanza):
    ## Return a list of flag strings (no untrusted text but file names
    ## and field values, which have passed the allow-list).
    out = []
    for member in SCRIPTS:
        if member in deb.control_files:
            out.append(f"maintainer script: {member}")
            if FETCH.search(deb.control_files[member][1]):
                out.append(f"{member} downloads or compiles something")
    for path in sorted(deb.data_files):
        if path.startswith(SENSITIVE):
            out.append(f"sensitive path: {path}")
    for field in RELATIONS:
        new = deb.control.get(field)
        old = old_stanza.get(field) if old_stanza else None
        if new != old:
            out.append(f"{field}: {old or '(none)'} -> {new or '(none)'}")
    everything = [(f"control/{m}", d) for m, (_, d) in
                  deb.control_files.items()]
    everything += [(p, d) for p, (_, d) in deb.data_files.items()]
    for name, data in sorted(everything):
        if BASE64.search(data):
            out.append(f"long base64 run in {name}")
        if HEX.search(data):
            out.append(f"long hex run in {name}")
        if DECODE.search(data):
            out.append(f"decoding command in {name}")
    return out
