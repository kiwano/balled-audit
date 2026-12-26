import hashlib
import os
import time

from . import (assemble, baseline, changes, charset, confirm, debs, flags,
               manifest, preflight, publish, review, sign, snapshot, state)
from .changes import ADD, APPROVED, REJECTED, REMOVE, UNCHANGED, UPGRADE
from .display import safe
from .errors import Reject, Stop
from .gitmirror import Mirror


def main(argv, config_link=None):
    ## config_link is for tests only; the command line never sets it.
    if argv:
        print("usage: balled-audit (no arguments)")
        return 2
    try:
        run(config_link)
    except Stop as e:
        print(f"balled-audit: stopped: {e}")
        return 1
    except KeyboardInterrupt:
        print("\nballed-audit: interrupted; nothing was signed or recorded")
        return 1
    return 0


def run(config_link):
# 1 Preflight [balledaudit/main.py]
#
# Check the environment before touching anything Claude controls
# (1.1 to 1.8).  Any failure stops the run.
#
    config_dir, cfd = preflight.config_dir(config_link)
    lock = preflight.lock(cfd)
    cfg = preflight.read_config(cfd)
    cfg.config_dir = config_dir
    preflight.check_user(cfg)
    preflight.check_hardlinks()
    preflight.check_programs()
    key_expiry = preflight.check_key(cfg)
    preflight.check_code()
    approved = state.read_state(cfd)
    log = state.read_log(cfd)

# 2 Snapshot [balledaudit/main.py]
#
# Make a fresh private working directory under the config directory,
# in work/, and copy into it everything the run will read from
# Claude's directories.  Every later step uses only the snapshot.
# The working directory is removed when the run ends.
#
    snap = snapshot.Snapshot(config_dir)
    try:
        snapshot.copy_index(cfg, snap)
        work(cfg, cfd, snap, approved, log, key_expiry)
    finally:
        snap.remove()
        os.close(lock)


def work(cfg, cfd, snap, approved, log, key_expiry):
# 3 Baseline [balledaudit/main.py]
#
# Establish the last state kris signed, and check it against the
# state file.
#
    signed, signed_until = baseline.read_signed(cfg, snap)
    baseline.check_state(signed, approved)
    if signed is None:
        print("no signed index yet: first run")
    elif signed_until is None:
        print("the signed index has no Valid-Until")
    else:
        days = (signed_until.timestamp() - time.time()) / 86400
        print(f"the signed index is valid for {days:.1f} more days" if
              days > 0 else f"the signed index EXPIRED {-days:.1f} days ago")

# 4 Change set [balledaudit/main.py]
#
# Read Claude's proposal, work out what changes, and reject what is
# never acceptable.  Show a summary; kris continues or aborts.
#
    ops = changes.parse_proposal(
        snap.read("proposal") if snap.has("proposal") else None, approved)
    snapshot.copy_debs(cfg, snap, baseline.signed_filenames(signed) +
                       [op[2] for op in ops if op[0] == "add"])
    baseline.check_pool(signed, snap)
    debian = changes.debian_names(cfg)
    chs = changes.classify(ops, approved, snap, debian, cfg.collision_ok)
    for c in chs:
        if c.kind in (ADD, UPGRADE) and state.rejected_before(log, c.sha256):
            c.notes.append("this deb was rejected before")
    print()
    print("change set:")
    for c in chs:
        print(f"  {review.describe(c)}")
    for c in chs:
        for r in c.reasons:
            print(f"  {c.name}: {r}")
    if review.ask("continue? [y/N] ") != "y":
        raise Stop("aborted at the change set")

# 5 Must-pass checks [balledaudit/main.py]
#
# Every added or upgraded package must pass 5.1 to 5.5.  A failure
# marks the package FAILED with the reason, and the run goes on.
# 5.6 collects risk flags, which never fail a package.
#
    for c in chs:
        if c.kind in (ADD, UPGRADE) and c.status != changes.FAILED:
            print(f"checking {c.name} {c.version} ...")
            try:
                check_package(cfg, snap, c, debian, signed)
            except Reject as e:
                c.fail(str(e))

# 6 Review [balledaudit/main.py]
#
# kris reviews the changed packages in any order from a menu (6.1)
# and decides on each (6.2).
#
    review.menu(chs)

# 7 Assemble [balledaudit/main.py]
#
# Build the new index from the approved state plus the approved
# changes.
#
    entries = assemble.new_set(approved, chs)
    until = assemble.valid_until(key_expiry)
    if until - time.time() < 30 * 86400:
        print("warning: the signing key expires within 30 days")
    packages, release, until = assemble.build(snap, entries, until)
    release_sha = hashlib.sha256(release).hexdigest()

# 8 Final confirmation [balledaudit/main.py]
#
# Show what will be signed (8.1) and ask (8.2).
#
    confirm.show(confirm.layout(approved, entries, release_sha,
                                assemble.http_date(until)))
    if not confirm.confirmed():
        raise Stop("not signed")

# 9 Sign [balledaudit/main.py]
#
# Sign Release (9.1).
#
    inrelease = sign.sign(cfg, snap, release)

# 10 Write to the live repository [balledaudit/main.py]
#
# Write the new index into repo_dir (10.1, 10.2).
#
    publish.write(cfg, packages, release, inrelease)
    print("wrote Packages, Release and InRelease to " + cfg.repo_dir)

# 11 Record [balledaudit/main.py]
#
# Only after the live repository is written, record what was signed
# (11.1 to 11.4).  A crash before this point leaves the state file
# behind the signature, which only means re-auditing.
#
    state.write_state(cfd, entries)
    lines = []
    for c in chs:
        if c.kind == UNCHANGED or c.status not in (APPROVED, REJECTED):
            continue
        if c.kind == REMOVE:
            if c.status == APPROVED:
                e = c.old
                lines.append(f"remove {e.name} {e.version} {e.commit} "
                             f"{e.sha256}")
            continue
        action = "approve" if c.status == APPROVED else "reject"
        lines.append(f"{action} {c.name} {c.version} {c.commit or '-'} "
                     f"{c.sha256}")
    lines.append(f"sign {release_sha} valid-until "
                 f"{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(until))}")
    state.append_log(cfd, lines)
    for c in chs:
        if c.kind in (ADD, UPGRADE) and c.status == APPROVED:
            c.mirror.pin(c.commit)
    state.commit_history(cfg.config_dir, "balled-audit: signed " +
                         release_sha[:16])
    print("recorded; done")


def check_package(cfg, snap, c, debian, signed):
    ## 5.1 to 5.6 for one package; raises Reject on failure.
    deb = debs.read_deb(snap.file(c.filename))
    c.deb = deb

    ## 5.3 on the deb before anything shows its contents.
    for name, (_, data) in sorted(deb.control_files.items()):
        why = charset.check(name.encode()) or charset.check(data)
        if why:
            raise Reject(f"control member {safe(name)}: {why}")
    for path, (_, data) in sorted(deb.data_files.items()):
        why = charset.check(path.encode()) or charset.check(data)
        if why:
            raise Reject(f"{safe(path)}: {why}")
    for path in sorted(deb.data_dirs):
        why = charset.check(path.encode())
        if why:
            raise Reject(f"directory {safe(path)}: {why}")

    debs.check_control(c, deb, cfg)
    changes.check_provides(c, debian, cfg.collision_ok)
    if c.status == changes.FAILED:
        return

    mirror = Mirror(cfg.config_dir, c.name, cfg.url_prefix)
    mirror.fetch(c.url)
    if not mirror.is_commit(c.commit):
        raise Reject(f"commit {c.commit} not found in {c.url}")
    old = c.old.commit if c.old else None
    if old is not None:
        if not mirror.is_commit(old):
            raise Reject(f"the approved commit {old} is missing: was "
                         f"history rewritten?")
        if not mirror.is_ancestor(old, c.commit):
            raise Reject("the new commit doesn't descend from the "
                         "approved one: was history rewritten?")
    files = mirror.files(c.commit)
    trees = [("new tree", files)]
    if old is not None:
        trees.append(("approved tree", mirror.files(old)))
    for label, tree in trees:
        for path, data in sorted(tree.items()):
            why = charset.check(path)
            if why:
                raise Reject(f"{label}: a path: {why}")
            why = charset.check(data)
            if why:
                raise Reject(f"{label}: {safe(path)}: {why}")
    for sha, raw in mirror.commits(old, c.commit):
        why = charset.check(raw)
        if why:
            raise Reject(f"commit {sha}: {why}")
    c.mirror = mirror

    if b"balled-manifest" not in files:
        raise Reject("no balled-manifest in the commit")
    man = manifest.parse(files[b"balled-manifest"])
    manifest.check_match(c, deb, files, man)

    c.flags = flags.flags(c, deb, (signed or {}).get(c.name))
