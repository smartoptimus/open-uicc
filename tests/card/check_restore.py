#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""The tests of suite c102230 that are run with --modify put back the
test files of ETSI TS 102 230-2 clause 4.5.2.2 that the card had.

    check_restore.py <uicc-test> <card dir> <card description> <work dir> [uicc-test option ...]

The files of a copy of the card get other contents of the same sizes
(those the tests write would hide a missing restore); after the tests
their contents and file descriptions have to be those again. Then, with
one of the files gone, the card has to be left alone. Exit status 0 when
all is so, 1 when not, 2 when the tests could not run.
"""

import os
import shutil
import subprocess
import sys

USIM = "3f00/7ff0"
# path, other contents of the same size (hex)
FILES = [
    ("6f0a", "0102030405060708090a0b"),
    ("6f0b", None),
    ("6f0c", None),
    ("6f0d", "0a0a0a0b0b0b0c0c0c0d0d0d"),
    ("6f0e", "1112131415161718ff"),
    ("5ffa/4ffa", "212223242526"),
    ("5ffa/4ffb", None),
    ("5ffa/4ffc", "313233343536"),
    ("6f0f", None),
    ("6f10", None),
]


def read(path):
    with open(path) as f:
        return f.read().strip().lower()


def main():
    if len(sys.argv) < 5:
        print(__doc__, file=sys.stderr)
        return 2
    test, card, conf, work = sys.argv[1:5]
    extra = sys.argv[5:]
    before = os.path.join(work, "restore.before")
    run = os.path.join(work, "restore.run")
    for d in (before, run):
        shutil.rmtree(d, ignore_errors=True)
    shutil.copytree(card, before)
    for name, data in FILES:
        path = os.path.join(before, USIM, name)
        if not os.path.exists(path):
            print(f"no {USIM}/{name} in {card}", file=sys.stderr)
            return 2
        if data is not None:
            assert len(data) == len(read(path)), name
            with open(path, "w") as f:
                f.write(data)
    shutil.copytree(before, run)
    r = subprocess.run([test, "--card", "sim:" + run, "--conf", conf, "--modify"] + extra + ["c102230"],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    sys.stdout.write(r.stdout)
    if r.returncode not in (0, 1) or "TAP version" not in r.stdout:
        return 2
    bad = 0
    for name, _ in FILES:
        for suffix in ("", ".def"):
            a = read(os.path.join(before, USIM, name + suffix))
            b = read(os.path.join(run, USIM, name + suffix))
            if a != b:
                print(f"not put back: {USIM}/{name}{suffix}\n  before {a}\n  after  {b}")
                bad = 1
    if r.returncode:
        print("c102230 failed")
        bad = 1
    if not bad:
        print("test files put back")

    # a card with only some of the test files: none of them changed
    part = os.path.join(work, "restore.part")
    shutil.rmtree(part, ignore_errors=True)
    for suffix in ("", ".def"):
        os.remove(os.path.join(before, USIM, "6f0e" + suffix))
    shutil.copytree(before, part)
    r = subprocess.run([test, "--card", "sim:" + part, "--conf", conf, "--modify"] + extra
                       + ["c102230/c102230_transparent"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    sys.stdout.write(r.stdout)
    if r.returncode or "# SKIP the card has only some" not in r.stdout:
        print("c102230_transparent not skipped on a card with only some test files")
        bad = 1
    for name, _ in FILES:
        if name == "6f0e":
            continue
        for suffix in ("", ".def"):
            if read(os.path.join(before, USIM, name + suffix)) != read(os.path.join(part, USIM, name + suffix)):
                print(f"changed on a card with only some test files: {USIM}/{name}{suffix}")
                bad = 1
    if not bad:
        print("a card with only some test files left alone")
    return bad


if __name__ == "__main__":
    sys.exit(main())
