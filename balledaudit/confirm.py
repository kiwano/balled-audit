import shutil

from .errors import Stop
from .review import ask

# 8.1 Layout [balledaudit/confirm.py]
#
# Each package, in the new set or removed, gets a heading line with
# its name, marked "(changed)" if it changes, and two lines below it:
# "new" above "old", each with the version, commit and deb SHA256,
# in aligned columns.  A missing side reads "(none: new package)" or
# "(removed)".  A blank line separates packages.  Then comes the
# SHA256 of the Release to be signed, and its Valid-Until.  If the
# terminal is narrower than the widest line, stop rather than wrap.
#


def side(label, entry, width, missing):
    if entry is None:
        return f"  {label} {missing}"
    return (f"  {label} {entry.version:<{width}}  commit {entry.commit}  "
            f"deb {entry.sha256}")


def layout(old, new, release_sha, until_text):
    ## old, new: {name: Entry}.  Return the lines to show.
    names = sorted(set(old) | set(new))
    width = max([len(e.version) for e in list(old.values()) +
                 list(new.values())] + [1])
    lines = []
    for name in names:
        o, n = old.get(name), new.get(name)
        lines.append(name + ("  (changed)" if o != n else ""))
        lines.append(side("new", n, width, "(removed)"))
        lines.append(side("old", o, width, "(none: new package)"))
        lines.append("")
    lines.append(f"Release SHA256 {release_sha}")
    lines.append(f"Valid-Until    {until_text}")
    return lines


def show(lines):
    columns = shutil.get_terminal_size().columns
    widest = max(len(l) for l in lines)
    if widest > columns:
        raise Stop(f"the terminal is {columns} columns wide; the "
                   f"confirmation needs {widest}")
    print()
    for line in lines:
        print(line)


# 8.2 Confirmation [balledaudit/confirm.py]
#
# kris types the word "sign".  Anything else aborts without signing.
#


def confirmed():
    return ask("type 'sign' to sign: ") == "sign"
