# 12.2 Control file parsing [balledaudit/deb822.py]
#
# A strict parser for control files, Packages and Release.  A stanza
# is a run of non-blank lines.  A field line is a name of letters,
# digits and hyphens, starting with a letter or digit, then ":" and
# the value.  A line starting with a space continues the previous
# field.  Duplicate fields, comments and anything else are errors.
#

import re

FIELD = re.compile(r"([A-Za-z0-9][A-Za-z0-9-]*):(.*)\Z")


class ParseError(Exception):
    pass


def parse_stanzas(text):
    ## Parse text (str) into a list of stanzas; each stanza is a dict
    ## from field name to value, in order.  A value's first line has
    ## its leading spaces removed; continuation lines are kept as they
    ## are, joined by newlines.
    stanzas = []
    current = None
    name = None
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    for n, line in enumerate(lines, 1):
        if line == "":
            if current is not None:
                stanzas.append(current)
            current = None
            continue
        if line.startswith(" "):
            if current is None:
                raise ParseError(f"line {n}: continuation without field")
            current[name] += "\n" + line
            continue
        m = FIELD.match(line)
        if not m:
            raise ParseError(f"line {n}: not a field")
        name = m.group(1)
        if current is None:
            current = {}
        ## Field names are case-insensitive in Debian; compare that way.
        if name.lower() in (k.lower() for k in current):
            raise ParseError(f"line {n}: duplicate field {name}")
        current[name] = m.group(2).lstrip(" ")
    if current is not None:
        stanzas.append(current)
    return stanzas


def parse_one(text):
    ## Parse text that must hold exactly one stanza.
    stanzas = parse_stanzas(text)
    if len(stanzas) != 1:
        raise ParseError(f"expected one stanza, found {len(stanzas)}")
    return stanzas[0]
