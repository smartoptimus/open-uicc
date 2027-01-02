# SPDX-License-Identifier: CC-BY-SA-4.0
"""Check that specs/README.md lists every document the repository uses.

- every RFC cited (outside the documents of specs/) is in specs/rfc and has a row in the RFC table;
- every file in specs/rfc, specs/nist, specs/secg, specs/tca, specs/oasis and specs/gp has
  its row, and every link of the catalog into those folders leads to a file;
- every ETSI, 3GPP and 3GPP2 specification of the catalog (the next steps
  included) is in specs/fetch.sh, and fetch.sh has each entry once.

Usage: python3 -I check_catalog.py <source dir>
"""
import os
import re
import subprocess
import sys

root = sys.argv[1] if len(sys.argv) > 1 else "."
specs = os.path.join(root, "specs")
readme = open(os.path.join(specs, "README.md"), encoding="utf-8").read()
fetch = open(os.path.join(specs, "fetch.sh"), encoding="utf-8").read()
errors = []


def files(sub):
    return sorted(os.listdir(os.path.join(specs, sub)))


# the RFCs: cited, stored, listed
try:
    tracked = subprocess.run(["git", "-C", root, "ls-files"], capture_output=True, text=True,
                             check=True).stdout.split("\n")
except (OSError, subprocess.CalledProcessError):
    tracked = []
    for d, _, fs in os.walk(root):
        tracked += [os.path.relpath(os.path.join(d, f), root) for f in fs]
cited = {}
for path in tracked:
    if not path or (path.startswith("specs/") and path != "specs/README.md") or "/.git/" in path:
        continue
    try:
        text = open(os.path.join(root, path), encoding="utf-8").read()
    except (OSError, UnicodeDecodeError):
        continue
    for m in re.finditer(r"\bRFC ?(\d{3,4})\b", text):
        cited.setdefault(int(m.group(1)), path)
stored = {int(f[3:-4]) for f in files("rfc") if re.fullmatch(r"rfc\d+\.txt", f)}
rows = {int(n) for n in re.findall(r"^\| \[RFC (\d+)\]\(", readme, re.M)}
for n, path in sorted(cited.items()):
    if n not in stored:
        errors.append("RFC %d (cited in %s) is not in specs/rfc" % (n, path))
for n in sorted(stored ^ rows):
    errors.append("RFC %d: %s" % (n, "stored without a row" if n in stored else "a row without the file"))
for f in files("rfc"):
    if not re.fullmatch(r"rfc\d+\.txt", f):
        errors.append("specs/rfc/%s: not an RFC" % f)

# the NIST publications, SEC 1, SEC 2, the TCA and OASIS documents
stored_subs = ("nist", "secg", "tca", "oasis", "gp")
for sub in stored_subs:
    for f in files(sub):
        if "(%s/%s)" % (sub, f) not in readme:
            errors.append("specs/%s/%s has no row" % (sub, f))
for sub, f in re.findall(r"\]\((nist|secg|tca|oasis|gp|rfc)/([^)]+)\)", readme):
    if not os.path.isfile(os.path.join(specs, sub, f)):
        errors.append("the catalog links %s/%s, which is not there" % (sub, f))

# the downloads
entries = re.findall(r"^([a-z0-9]+) (\S+) (?:url|3gpp):", fetch, re.M)
for e in sorted(set(entries)):
    if entries.count(e) > 1:
        errors.append("fetch.sh has %s %s more than once" % e)
names = {n.replace(".", "").replace(" ", "") for _, n in entries}
section = None
for line in readme.split("\n"):
    if line.startswith("## ") or line.startswith("### "):
        section = line.lstrip("#").strip()
        continue
    if not line.startswith("| [") or not (section in ("ETSI (smart card platform)", "3GPP",
                                                          "Conformance test specifications",
                                                          "3GPP2 (cdma2000)") or
                                          section.startswith("Step ")):
        continue
    first = line.split("|")[1]
    for a, b in re.findall(r"(?:TS|TR) ?(\d{3} \d{3}(?:-\d)?|\d{2}\.\d{3})|([CSX]\.[SR]\d{4}(?:-[A-Z0-9])?)", first):
        key = (a or b).replace(".", "").replace(" ", "")
        if not any(n == key or n.startswith(key) for n in names):
            errors.append("%s: %s is not in fetch.sh" % (section, a or b))

for e in errors:
    print(e)
print("specs catalog: %d RFCs, %d other stored documents, %d downloads; %s" %
      (len(stored), sum(len(files(d)) for d in stored_subs), len(entries), "FAILED" if errors else "OK"))
sys.exit(1 if errors else 0)
