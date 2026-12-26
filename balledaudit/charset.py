# 5.3 Character allow-list [balledaudit/charset.py]
#
# Each of the following must decode as strict UTF-8, and every
# character in it must be in the allow-list:
#  - every path and file in the new tree, and in the approved tree
#    for an upgrade, since its lines appear in the diff too;
#  - every raw commit object in the reviewed range: messages,
#    authors and committers;
#  - every member name and member of the deb.
# The allow-list is LF, the printable ASCII characters 0x20 to 0x7E,
# and 223 further characters: those in ISO 8859 parts 1, 2, 3, 4,
# 10, 14 and 15, less these:
#   the C1 controls U+0080 to U+009F, no-break space U+00A0, soft
#   hyphen U+00AD, the spacing accents U+00A8 U+00AF U+00B4 U+00B8
#   U+02C7 U+02D8 U+02D9 U+02DB U+02DD, the ordinals U+00AA U+00BA,
#   horizontal bar U+2015, D with stroke U+0110, multiplication sign
#   U+00D7, broken bar U+00A6 and middle dot U+00B7.
# The code lists the allowed characters as explicit code points.
# Tab and CR are not allowed.
#

## The allowed characters, as inclusive ranges of code points.
RANGES = (
    (0x000A, 0x000A),
    (0x0020, 0x007E),
    (0x00A1, 0x00A5), (0x00A7, 0x00A7), (0x00A9, 0x00A9),
    (0x00AB, 0x00AC), (0x00AE, 0x00AE), (0x00B0, 0x00B3),
    (0x00B5, 0x00B6), (0x00B9, 0x00B9), (0x00BB, 0x00D6),
    (0x00D8, 0x010F), (0x0111, 0x0113), (0x0116, 0x012B),
    (0x012E, 0x0131), (0x0134, 0x013E), (0x0141, 0x0148),
    (0x014A, 0x014D), (0x0150, 0x017E),
    (0x1E02, 0x1E03), (0x1E0A, 0x1E0B), (0x1E1E, 0x1E1F),
    (0x1E40, 0x1E41), (0x1E56, 0x1E57), (0x1E60, 0x1E61),
    (0x1E6A, 0x1E6B), (0x1E80, 0x1E85), (0x1EF2, 0x1EF3),
    (0x20AC, 0x20AC),
)

ALLOWED = frozenset(c for lo, hi in RANGES for c in range(lo, hi + 1))

## LF, 95 printable ASCII characters, 223 others.
assert len(ALLOWED) == 1 + 95 + 223


def allowed(ch):
    return ord(ch) in ALLOWED


# 5.4 No binaries [balledaudit/charset.py]
#
# The allow-list excludes NUL and every control character but LF, so
# 5.3 already rejects binaries.  To make the reason clear, a file
# that starts with a known signature is reported as what it is: ELF,
# Java class, WebAssembly, zip or jar, gzip.
#

SIGNATURES = (
    (b"\x7fELF", "an ELF executable or library"),
    (b"\xca\xfe\xba\xbe", "a Java class file"),
    (b"\x00asm", "a WebAssembly module"),
    (b"PK\x03\x04", "a zip or jar archive"),
    (b"\x1f\x8b", "gzip data"),
)


def check(data):
    ## Return None if data (bytes) passes 5.3 and 5.4, or the reason it
    ## fails, which contains no untrusted text.
    for magic, what in SIGNATURES:
        if data.startswith(magic):
            return f"binary file: {what}"
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError as e:
        return f"not valid UTF-8 at byte {e.start}"
    for i, ch in enumerate(text):
        if ord(ch) not in ALLOWED:
            line = text.count("\n", 0, i) + 1
            return f"character U+{ord(ch):04X} not allowed (line {line})"
    return None
