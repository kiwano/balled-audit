## Tests for balled-audit.  Run from the repository top:
##   python3 -IB -m unittest discover tests
## Hostile bytes are written with chr() or \x escapes, never literally.

import builtins
import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(
    __file__)), ".."))

from balledaudit import (charset, deb822, display, gitmirror,  # noqa
                         main, manifest, preflight, safefs)
from balledaudit.errors import Reject, Stop  # noqa: E402

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(
    __file__)), "..", "tools"))
import build_deb  # noqa: E402

ESC = chr(0x1B)
RLO = chr(0x202E)


class Charset(unittest.TestCase):

    def test_allow_list_matches_derivation(self):
        ## Derive the list from Python's codecs, as SPEC.txt 5.3 says.
        derived = {0x0A} | set(range(0x20, 0x7F))
        for part in (1, 2, 3, 4, 10, 14, 15):
            for b in range(0xA0, 0x100):
                try:
                    derived.add(ord(bytes([b]).decode(f"iso8859-{part}")))
                except UnicodeDecodeError:
                    pass
        derived -= {0xA0, 0xAD, 0xA8, 0xAF, 0xB4, 0xB8, 0x2C7, 0x2D8, 0x2D9,
                    0x2DB, 0x2DD, 0xAA, 0xBA, 0x2015, 0x110, 0xD7, 0xA6,
                    0xB7}
        self.assertEqual(derived, set(charset.ALLOWED))

    def test_rejects(self):
        for bad in (ESC + "[8m", "\t", "\r\n", RLO, chr(0x85), chr(0xA0),
                    chr(0x0430), chr(0x200B)):
            self.assertIsNotNone(charset.check(("x" + bad).encode()), bad)
        self.assertIn("ELF", charset.check(b"\x7fELF\x02\x01"))
        self.assertIn("UTF-8", charset.check(b"caf\xc3"))
        self.assertIn("UTF-8", charset.check(b"\xc0\xaf"))  ## overlong

    def test_accepts(self):
        text = "T" + chr(0xF3) + "rshavn, " + chr(0x15F) + "ehir " + \
            chr(0x20AC) + "\n"
        self.assertIsNone(charset.check(text.encode()))

    def test_safe(self):
        shown = display.safe(("a" + ESC + "[2J" + RLO + "\\").encode() +
                             b"\xff")
        self.assertEqual(shown, "a\\x1b[2J\\u202e\\\\\\xff")


class Deb822(unittest.TestCase):

    def test_parse(self):
        s = deb822.parse_one("Package: x\nDescription: a\n more\n")
        self.assertEqual(s["Description"], "a\n more")

    def test_errors(self):
        for bad in ("A: 1\na: 2\n", "# c\nA: 1\n", " x\n", "bad line\n"):
            with self.assertRaises(deb822.ParseError):
                deb822.parse_stanzas(bad)


class Log(unittest.TestCase):

    def test_rejected_before(self):
        from balledaudit import state
        line = "2026-12-25T00:00:00Z reject x 1.0 " + "a" * 40 + " " + \
            "b" * 64
        self.assertTrue(state.rejected_before([line], "b" * 64))
        self.assertFalse(state.rejected_before([line], "c" * 64))


class Manifest(unittest.TestCase):

    def test_parse(self):
        c, d = manifest.parse(b"balled-manifest 1\ncontrol control "
                              b"debian/control\ndata 0755 /usr/bin/x x\n")
        self.assertEqual(d["/usr/bin/x"], (0o755, "x"))

    def test_errors(self):
        for bad in (b"data 0755 /usr/bin/x x\n",
                    b"balled-manifest 1\ndata 4755 /usr/bin/x x\n",
                    b"balled-manifest 1\ncontrol control c\n"
                    b"data 0644 /usr/../etc/x x\n",
                    b"balled-manifest 1\ncontrol control ../c\n",
                    b"balled-manifest 1\ndata 0644 /x x\n"):
            with self.assertRaises(Reject):
                manifest.parse(bad)


class SafeFs(unittest.TestCase):

    def test_symlinks_refused(self):
        with tempfile.TemporaryDirectory() as t:
            os.mkdir(os.path.join(t, "real"))
            os.symlink(os.path.join(t, "real"), os.path.join(t, "link"))
            with self.assertRaises(Stop):
                safefs.open_dir(os.path.join(t, "link"))
            with open(os.path.join(t, "secret"), "w") as f:
                f.write("x")
            os.symlink(os.path.join(t, "secret"), os.path.join(t, "real",
                                                              "f"))
            fd = safefs.open_dir(os.path.join(t, "real"))
            with self.assertRaises(Stop):
                safefs.read_file(fd, "f")
            os.mkfifo(os.path.join(t, "real", "fifo"))
            with self.assertRaises(Stop):
                safefs.read_file(fd, "fifo")
            ## A planted symlink at the target name is replaced, not
            ## followed.
            os.symlink(os.path.join(t, "secret"), os.path.join(t, "real",
                                                              "InRelease"))
            safefs.write_file(fd, "InRelease", b"new", 0o664)
            with open(os.path.join(t, "secret")) as f:
                self.assertEqual(f.read(), "x")
            os.close(fd)

    def test_group_writable_refused(self):
        with tempfile.TemporaryDirectory() as t:
            d = os.path.join(t, "d")
            os.mkdir(d, 0o700)
            os.chmod(t, 0o775)
            with self.assertRaises(Stop):
                preflight.check_components(d, os.geteuid())

    def test_own_code(self):
        ## 1.8, with the path components above top left to check_components.
        with tempfile.TemporaryDirectory() as t, \
                mock.patch.object(preflight, "check_components"):
            top = os.path.join(t, "balledaudit")
            os.mkdir(top, 0o755)
            f = os.path.join(top, "main.py")
            with open(f, "w") as fh:
                fh.write("pass\n")
            os.chmod(f, 0o644)
            preflight.check_code(top)
            os.chmod(f, 0o664)
            with self.assertRaises(Stop):
                preflight.check_code(top)
            os.chmod(f, 0o644)
            os.mkdir(os.path.join(top, "__pycache__"))
            os.chmod(os.path.join(top, "__pycache__"), 0o775)
            with self.assertRaises(Stop):
                preflight.check_code(top)
            os.rmdir(os.path.join(top, "__pycache__"))
            os.symlink("main.py", os.path.join(top, "x.py"))
            with self.assertRaises(Stop):
                preflight.check_code(top)


## End-to-end ---------------------------------------------------------


def read(d, name):
    with open(os.path.join(d, name), "rb") as f:
        return f.read()


def sh(*argv, cwd=None, input=None):
    return subprocess.run(argv, cwd=cwd, input=input, check=True,
                          capture_output=True).stdout


CONTROL = """Package: hello
Version: {version}
Architecture: all
Maintainer: Test <test@example.invalid>
Vcs-Git: {url}
Description: test package
 It says hello.
"""

MANIFEST = """balled-manifest 1
control control debian/control
control postinst debian/postinst
data 0755 /usr/bin/hello hello
data 0644 /etc/cron.d/hello cron
"""


class EndToEnd(unittest.TestCase):

    def setUp(self):
        os.umask(0o022)
        self.tmp = tempfile.TemporaryDirectory(prefix="ba")
        t = self.t = self.tmp.name
        for d in ("repo/pool", "staging", "remotes", "lists", "home/.config",
                  "build"):
            os.makedirs(os.path.join(t, d))
        ## GnuPG home with a passphrase-less test key.
        self.gnupg = os.path.join(t, "g")
        os.mkdir(self.gnupg, 0o700)
        sh("gpg", "--homedir", self.gnupg, "--batch", "--passphrase", "",
           "--quick-generate-key", "balled test", "ed25519", "sign", "1y")
        out = sh("gpg", "--homedir", self.gnupg, "--with-colons",
                 "--list-secret-keys").decode()
        self.fpr = [l.split(":")[9] for l in out.split("\n")
                    if l.startswith("fpr")][0]
        ## Config directory.
        cfg = self.cfg = os.path.join(t, "cfg")
        os.mkdir(cfg, 0o700)
        self.link = os.path.join(t, "home/.config/balled-audit")
        os.symlink(cfg, self.link)
        self.write(cfg, "SENTINEL", "balled-audit config directory\n")
        self.write(cfg, "state", "balled-audit-state 1\n")
        self.url_prefix = f"file://{t}/remotes/"
        self.write(cfg, "config", "\n".join([
            "balled-audit-config 1",
            f"key_fingerprint {self.fpr}",
            f"gnupg_home {self.gnupg}",
            f"repo_dir {t}/repo",
            f"staging_dir {t}/staging",
            f"url_prefix {self.url_prefix}",
            f"debian_lists {t}/lists",
            "debian_prefix deb.debian.org_",
            ""]))
        with open(os.path.join(cfg, "balled.gpg"), "wb") as f:
            f.write(sh("gpg", "--homedir", self.gnupg, "--export", self.fpr))
        for name in ("SENTINEL", "state", "config", "balled.gpg"):
            os.chmod(os.path.join(cfg, name), 0o600)
        self.write(t + "/lists", "deb.debian.org_test_Packages",
                   "Package: coreutils\nProvides: mail-transport-agent\n")
        ## The package's git repository.
        self.src = os.path.join(t, "remotes", "hello.git")
        os.mkdir(self.src)
        sh("git", "init", "-q", "-b", "main", cwd=self.src)
        sh("git", "config", "user.name", "Test", cwd=self.src)
        sh("git", "config", "user.email", "test@example.invalid",
           cwd=self.src)

    def tearDown(self):
        sh("gpgconf", "--homedir", self.gnupg, "--kill", "gpg-agent")
        self.tmp.cleanup()

    def write(self, d, name, text, mode=None):
        path = os.path.join(d, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(text.encode() if isinstance(text, str) else text)
        if mode is not None:
            os.chmod(path, mode)

    def commit(self, version, hello=b"#!/bin/sh\necho hello\n",
               orphan=False, name="hello"):
        src = self.src
        if orphan:
            sh("git", "checkout", "-q", "--orphan", "rewrite", cwd=src)
        url = f"{self.url_prefix}{name}.git"
        self.write(src, "debian/control",
                   CONTROL.format(version=version, url=url).replace(
                       "Package: hello", f"Package: {name}"))
        self.write(src, "debian/postinst", "#!/bin/sh\nexit 0\n", 0o755)
        self.write(src, "hello", hello, 0o755)
        self.write(src, "cron", "# nothing\n")
        self.write(src, "balled-manifest", MANIFEST)
        sh("git", "add", "-A", cwd=src)
        sh("git", "commit", "-q", "-m", f"version {version}", cwd=src)
        if orphan:
            sh("git", "branch", "-q", "-M", "main", cwd=src)
        return sh("git", "rev-parse", "HEAD", cwd=src).decode().strip()

    def build(self, version, commit, name="hello", src=None):
        ## Build the deb the way Claude does, with tools/build_deb.py.
        target = build_deb.build(src or self.src, commit,
                                 os.path.join(self.t, "repo", "pool"))
        self.assertEqual(os.path.basename(target),
                         f"{name}_{version}_all.deb")
        return f"pool/{name}_{version}_all.deb"

    def propose(self, *lines):
        self.write(self.t + "/staging", "proposal",
                   "balled-proposal 1\n" + "".join(l + "\n" for l in lines))

    def run_tool(self, answers):
        answers = iter(answers)
        with mock.patch.object(preflight, "check_components"), \
                mock.patch.object(preflight, "check_code"), \
                mock.patch.object(preflight, "check_user"), \
                mock.patch.object(gitmirror.Mirror, "show_log"), \
                mock.patch.object(gitmirror.Mirror, "show_diff"), \
                mock.patch.object(builtins, "input",
                                  lambda prompt="": next(answers)), \
                mock.patch.dict(os.environ, {"COLUMNS": "300"}):
            return main.main([], config_link=self.link)

    def state(self):
        return read(self.cfg, "state").decode()

    def test_workflow(self):
        ## 1. First run: add hello 0.1.
        c1 = self.commit("0.1")
        self.propose("add " + self.build("0.1", c1))
        self.assertEqual(self.run_tool(
            ["y", "1", "v", "a", "0", "y", "sign"]), 0)
        self.assertIn(f"package hello 0.1 {c1} ", self.state())
        inrelease = os.path.join(self.t, "repo", "InRelease")
        sh("gpgv", "--keyring", os.path.join(self.cfg, "balled.gpg"),
           inrelease)
        self.assertEqual(os.stat(inrelease).st_mode & 0o777, 0o664)

        ## 2. Upgrade hello to 0.2, and offer a package hiding an escape.
        c2 = self.commit("0.2", hello=b"#!/bin/sh\necho hello again\n")
        evil_src = os.path.join(self.t, "remotes", "evil.git")
        os.mkdir(evil_src)
        sh("git", "init", "-q", "-b", "main", cwd=evil_src)
        saved, self.src = self.src, evil_src
        sh("git", "config", "user.name", "Test", cwd=evil_src)
        sh("git", "config", "user.email", "test@example.invalid",
           cwd=evil_src)
        ce = self.commit("1.0", name="evil",
                         hello=("#!/bin/sh\necho ok" + ESC + "[8m; rm -rf ~"
                                + ESC + "[0m\n").encode())
        evil = self.build("1.0", ce, name="evil")
        self.src = saved
        self.propose("add " + self.build("0.2", c2), "add " + evil)
        ## evil is 1 (FAILED), hello is 2.
        self.assertEqual(self.run_tool(
            ["y", "1", "", "2", "a", "v", "a", "0", "y", "sign"]), 0)
        self.assertIn(f"package hello 0.2 {c2} ", self.state())
        self.assertNotIn("evil", self.state())

        ## 3. Rewritten history: 0.3 doesn't descend from 0.2.
        c3 = self.commit("0.3", orphan=True)
        self.propose("add " + self.build("0.3", c3))
        out = self.capture(["y", "1", "", "0", "y", "sign"])
        self.assertIn("doesn't descend", out)
        self.assertIn(f"package hello 0.2 {c2} ", self.state())

        ## 4. A signed deb changed in the pool stops the run.
        with open(os.path.join(self.t, "repo/pool/hello_0.2_all.deb"),
                  "ab") as f:
            f.write(b"x")
        self.propose()
        out = self.capture(["y", "0", "y", "sign"], code=1)
        self.assertIn("has changed since it was signed", out)

    def capture(self, answers, code=0):
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(self.run_tool(answers), code)
        return buf.getvalue()


if __name__ == "__main__":
    unittest.main()
