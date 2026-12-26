from .changes import (ADD, APPROVED, DEFERRED, FAILED, REJECTED, REMOVE,
                      UNCHANGED, UNREVIEWED, UPGRADE)
from .display import dim, safe
from .errors import Stop

# 6.1 Menu [balledaudit/review.py]
#
# Every package is listed under a fixed index: 1 to 9, then a to z,
# then A to Z.  Index 0 means "continue without approving any more".
# Each entry shows its status: unchanged, unreviewed, approved,
# rejected, deferred or FAILED.  The indices of unchanged, approved
# and rejected entries are dimmed, and the status is always written
# out.  An earlier rejection of the same deb (in the log, 11.2) is
# noted.  Choosing a FAILED entry shows why it failed; it can't be
# approved.  Choosing an unchanged entry shows its details.
# Decisions can be changed until 0 is chosen.  On 0, the tool lists
# the changes that will carry over to the next run, unreviewed or
# deferred, and asks for confirmation.
#

INDEX = "123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"


def ask(prompt):
    try:
        return input(prompt).strip()
    except EOFError:
        raise Stop("end of input")


def describe(c):
    ## One menu line's text after the index.
    if c.kind == UNCHANGED:
        what = f"{c.version}"
    elif c.kind == ADD:
        what = f"new, {c.version}"
    elif c.kind == UPGRADE:
        what = f"{c.old.version} -> {c.version}"
    else:
        what = f"remove {c.old.version}"
    status = c.kind if c.kind == UNCHANGED else c.status
    line = f"{c.name}  {what}  [{status}]"
    if c.notes:
        line += "  (" + "; ".join(c.notes) + ")"
    return line


def menu(changes):
    if len(changes) > len(INDEX):
        raise Stop(f"more than {len(INDEX)} packages: the menu can't "
                   f"index them")
    while True:
        print()
        for i, c in enumerate(changes):
            idx = INDEX[i]
            if c.kind == UNCHANGED or c.status in (APPROVED, REJECTED):
                idx = dim(idx)
            print(f"  {idx}  {describe(c)}")
        print("  0  continue without approving any more")
        choice = ask("choose: ")
        if choice == "0":
            pending = [c for c in changes if c.kind != UNCHANGED and
                       c.status in (UNREVIEWED, DEFERRED)]
            if pending:
                print("These carry over to the next run:")
                for c in pending:
                    print(f"  {describe(c)}")
            if ask("continue to assembly? [y/N] ") == "y":
                return
            continue
        if len(choice) != 1 or choice not in INDEX[:len(changes)]:
            print("no such entry")
            continue
        review(changes[INDEX.index(choice)])


# 6.2 Reviewing a package [balledaudit/review.py]
#
# Show the summary: versions, commits, deb SHA256, control fields,
# data files with their modes, and risk flags.  On request, show the
# commit log for the range (git log, through less), then the
# side-by-side diff from the approved commit to the new one (git
# diff, through delta).  A new package is diffed against the empty
# tree.  A package can be approved only after its diff has been
# shown in this run.  The decisions are approve, reject and defer.
# A removal is shown with its current details, and approved only by
# typing "remove <name>".
#


def summary(c):
    print()
    print(f"package {c.name}")
    if c.old is not None:
        print(f"  approved: {c.old.version}  commit {c.old.commit}")
        print(f"            deb {c.old.sha256}")
    if c.kind in (ADD, UPGRADE):
        print(f"  proposed: {c.version}  commit {c.commit or '?'}")
        print(f"            deb {c.sha256}")
    if c.reasons:
        print("  FAILED:")
        for r in c.reasons:
            print(f"    {r}")
        return
    if c.deb is not None:
        print("  control:")
        for line in c.deb.control_files["control"][1].decode().split("\n"):
            if line:
                print(f"    {line}")
        print("  files:")
        for path in sorted(c.deb.data_files):
            print(f"    {c.deb.data_files[path][0]:04o} {path}")
        for member in sorted(c.deb.control_files):
            if member != "control":
                print(f"    {c.deb.control_files[member][0]:04o} "
                      f"(control) {member}")
        print("  flags:" if c.flags else "  flags: none")
        for f in c.flags:
            print(f"    {f}")


def review(c):
    summary(c)
    if c.kind == UNCHANGED or c.status == FAILED:
        ask("press enter ")
        return
    if c.kind == REMOVE:
        answer = ask(f"type 'remove {c.name}' to approve the removal, "
                     f"r to keep it (reject), d to defer: ")
        if answer == f"remove {c.name}":
            c.status = APPROVED
        elif answer == "r":
            c.status = REJECTED
        elif answer == "d":
            c.status = DEFERRED
        return
    while True:
        answer = ask("v view log and diff, a approve, r reject, d defer, "
                     "enter back: ")
        if answer == "v":
            old = c.old.commit if c.old else None
            c.mirror.show_log(old, c.commit)
            c.mirror.show_diff(old, c.commit)
            c.diff_seen = True
        elif answer == "a":
            if not c.diff_seen:
                print("view the diff first")
                continue
            c.status = APPROVED
            return
        elif answer == "r":
            c.status = REJECTED
            return
        elif answer == "d":
            c.status = DEFERRED
            return
        elif answer == "":
            return
