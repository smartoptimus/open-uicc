#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Converts the test area files of 3GPP TS 31.048 Annex E (the loading,
test and cleaning scripts in the syntax of its Annex B) into APDU scripts of
uicc-test (docs/card-tests.md, "Scripts").

    python3 utils/ts31048.py <31048-xxx.zip or a directory> <output directory>

The input is the archive of the specification as specs/fetch.sh downloads it
(specs/docs/3gpp/31048-510.zip, with the inner archives
Annex_E_SIM_SourceScript.zip and Annex_E_USIM_SourceScript.zip) or a
directory with the .ldr, .scr and .clr files. The scripts are ETSI's and are
not part of this repository; only this converter is.

For each test area and number n, <mode>_<area>_<n>.ldr, .scr and .clr are run
in that order (TS 31.048 4.3.1.2) as one script <mode>_<area>_<n>.apdu:

    RST               reset; in SIM mode SELECT of the MF with class 'A0', in
                      USIM mode SELECT of the USIM by its partial AID
    INI <data>        profile sim|usim <data>: TERMINAL PROFILE, then the
                      proactive commands fetched and answered
    CMD <apdu> [data] (sw, ...)
                      the TPDU as it is (>>), then the expected data ('XX'
                      for any byte, '*' when not given) and status words
    SWI { sw: ... }   switch / case / end
    REM               a comment
"""

import io
import os
import re
import sys
import zipfile

USIM_SELECT = "00A4 0404 07 A0000000871002"
SIM_SELECT = "A0A4 0000 02 3F00"


def statements(text):
    """the statements of a script: continuation lines joined"""
    text = text.replace("\r", "")
    out, cur = [], ""
    for line in text.split("\n"):
        s = line.rstrip()
        if s.endswith("\\"):
            cur += s[:-1] + " "
            continue
        cur += s
        out.append(cur.strip())
        cur = ""
    if cur.strip():
        out.append(cur.strip())
    return out


def hexwords(s):
    return " ".join(w.upper() for w in s.split())


def convert(text, name):
    mode = "sim"
    lines = []
    for st in statements(text):
        if not st:
            continue
        word = st.split()[0].upper()
        rest = st[len(st.split()[0]):].strip()
        if word in ("SIM", "USIM"):
            mode = word.lower()
            lines.append("# mode %s" % mode)
        elif word == "RST":
            lines.append("reset")
            lines.append(">> " + (USIM_SELECT if mode == "usim" else SIM_SELECT))
        elif word == "INI":
            lines.append("profile %s %s" % (mode, hexwords(rest)))
        elif word == "REM":
            lines.append(("# " + rest).rstrip())
        elif word == "CMD":
            m = re.match(r"^([^\[\(]*)(\[[^\]]*\])?\s*(\([^\)]*\))?\s*$", rest)
            if not m:
                raise ValueError("%s: cannot read %r" % (name, st[:60]))
            apdu, data, sw = m.group(1), m.group(2), m.group(3)
            lines.append(">> " + hexwords(apdu))
            if data or sw:
                d = "".join(data[1:-1].split()).upper() if data else "*"
                if not d:
                    d = "*"
                sws = []
                for alt in (sw[1:-1].split(",") if sw else ["XXXX"]):
                    sws.append("".join(alt.split()).lower())
                lines.append("< %s %s" % (d, ",".join(sws)))
        elif word.startswith("SWI"):
            lines.append("switch")
        elif re.match(r"^[0-9A-Fa-fXx]{2}\s*[0-9A-Fa-fXx]{2}\s*:$", st):
            lines.append("case " + "".join(st[:-1].split()).lower())
        elif st == "}":
            lines.append("end")
        elif st == "{" or st.startswith("SWI"):
            continue
        else:
            # other statements are ignored by the parser (Annex B.1)
            lines.append("# (ignored) " + st)
    return lines


def collect(src):
    """{path: text} of the .ldr, .scr and .clr files"""
    files = {}

    def from_zip(z, prefix=""):
        for n in z.namelist():
            if n.lower().endswith(".zip"):
                from_zip(zipfile.ZipFile(io.BytesIO(z.read(n))), prefix + n + "/")
            elif n.lower().endswith((".ldr", ".scr", ".clr")):
                files[prefix + n] = z.read(n).decode("latin-1")

    if os.path.isdir(src):
        for d, _, fs in os.walk(src):
            for f in fs:
                if f.lower().endswith((".ldr", ".scr", ".clr")):
                    with open(os.path.join(d, f), encoding="latin-1") as fh:
                        files[os.path.join(d, f)] = fh.read()
    else:
        from_zip(zipfile.ZipFile(src))
    return files


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    files = collect(sys.argv[1])
    groups = {}
    for path, text in files.items():
        base = os.path.basename(path)
        stem, ext = os.path.splitext(base)
        groups.setdefault(stem.lower(), {})[ext.lower()] = (base, text)
    os.makedirs(sys.argv[2], exist_ok=True)
    for stem in sorted(groups):
        g = groups[stem]
        if ".scr" not in g:
            continue
        out = ["# Converted by utils/ts31048.py from the test area files of 3GPP TS 31.048",
               "# Annex E (ETSI copyright, not distributed with this repository):"]
        body = []
        for ext in (".ldr", ".scr", ".clr"):
            if ext in g:
                out.append("#   " + g[ext][0])
                body.append("")
                body.append("# ---- %s" % g[ext][0])
                body += convert(g[ext][1], g[ext][0])
        out.append("needs ota")
        if stem.startswith("usim"):
            out.append("needs usim")
        out.append("level modify")
        with open(os.path.join(sys.argv[2], stem + ".apdu"), "w") as f:
            f.write("\n".join(out + body) + "\n")
    print("%d scripts" % sum(1 for g in groups.values() if ".scr" in g))
    return 0


if __name__ == "__main__":
    sys.exit(main())
