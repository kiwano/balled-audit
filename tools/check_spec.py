#!/usr/bin/python3 -IB
## Usage: tools/check_spec.py [repository directory]
## Exit status 0 when SPEC.txt and the code agree, 1 otherwise.
# 13 Spec checker [tools/check_spec.py]
#
# tools/check_spec.py checks that SPEC.txt and the code agree:
#  - every line of SPEC.txt is "#" or starts with "# ", and is at
#    most 72 characters long;
#  - a section starts at a heading line, "# <number> <title> [<file>]",
#    and runs to the next heading; numbers increase;
#  - each tagged file exists, and the lines in it that are "#" or
#    start with "# " are exactly its sections, in order;
#  - no other .py file in the repository has such lines.
#

import os
import re
import sys

HEADING = re.compile(r"# ([0-9]+(?:\.[0-9]+)*) (.+) \[([^\]]+)\]\Z")
SPEC_LINE = re.compile(r"#( |\Z)")
MAX_LEN = 72


def spec_lines(text):
    ## The lines of a source file that count as specification.
    return [l for l in text.split("\n") if SPEC_LINE.match(l)]


def main(argv):
    root = argv[0] if argv else os.path.join(os.path.dirname(
        os.path.realpath(__file__)), "..")
    errors = []
    with open(os.path.join(root, "SPEC.txt"), encoding="ascii") as f:
        text = f.read()
    if not text.endswith("\n"):
        errors.append("SPEC.txt: no newline at end")
    lines = text[:-1].split("\n")

    ## Split SPEC.txt into sections, in order.
    sections = []
    last = ()
    for n, line in enumerate(lines, 1):
        if not SPEC_LINE.match(line):
            errors.append(f"SPEC.txt:{n}: not a spec line")
        if len(line) > MAX_LEN:
            errors.append(f"SPEC.txt:{n}: longer than {MAX_LEN}")
        m = HEADING.match(line)
        if m:
            number = tuple(int(x) for x in m.group(1).split("."))
            if number <= last:
                errors.append(f"SPEC.txt:{n}: section number out of order")
            last = number
            sections.append((m.group(3), []))
        elif not sections:
            errors.append(f"SPEC.txt:{n}: text before the first heading")
            continue
        sections[-1][1].append(line)

    ## The expected spec lines of each tagged file.
    expected = {}
    for tag, body in sections:
        if tag != "-":
            expected.setdefault(tag, []).extend(body)

    for tag, want in expected.items():
        path = os.path.join(root, tag)
        if not os.path.isfile(path):
            errors.append(f"{tag}: tagged in SPEC.txt but missing")
            continue
        with open(path, encoding="ascii") as f:
            got = spec_lines(f.read())
        if got != want:
            ## Report the first line where they differ.
            for i in range(max(len(got), len(want))):
                g = got[i] if i < len(got) else "<end>"
                w = want[i] if i < len(want) else "<end>"
                if g != w:
                    errors.append(f"{tag}: spec line {i + 1} differs:\n"
                                  f"  file: {g}\n  spec: {w}")
                    break

    ## No untagged .py file may carry spec lines.
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for name in filenames:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            if rel in expected or not (name.endswith(".py") or
                                       rel == "balled-audit"):
                continue
            with open(path, encoding="ascii") as f:
                if spec_lines(f.read()):
                    errors.append(f"{rel}: has spec lines but no section")

    for e in errors:
        print(e)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
