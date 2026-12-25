#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""The token tables of the Java Card API packages for src/jcvm.

Reads export files (Java Card Virtual Machine Specification 3.1, chapter 5)
and writes the C tables that the virtual machine links loaded CAP files
against: each package with its AID and version, each public class and
interface with its class token, its superclass and interfaces, its virtual
methods (virtual method tokens, interface method tokens for an interface),
its static methods and constructors (static method tokens) and its static
fields. Compile-time constants are not needed: the converter puts them into
the byte code.

    python3 -I utils/jc_exp2c.py EXPORT_ROOT [EXPORT_ROOT...] --packages \
        java/lang javacard/framework ... > src/jcvm/jc_api_tables.c
    clang-format -i src/jcvm/jc_api_tables.c

An export root holds the export files as <package>/javacard/<name>.exp. The
export files come with the development kits of the platform (Java Card, ETSI
TS 102 241, 3GPP TS 31.130, 3GPP TS 43.019 for sim.access and sim.toolkit, the
GlobalPlatform Card API); they are not part of this repository. The tables of
src/softsim/jcvm are made with the export files of Java Card 3.2.0 and the packages
in the order of jc_api_packages (new ones at the end: the classes keep their
indexes, which the stored heap holds).
"""

import argparse
import os
import struct
import sys


class Reader:
    def __init__(self, data):
        self.d, self.o = data, 0

    def u(self, n):
        v = int.from_bytes(self.d[self.o:self.o + n], "big")
        self.o += n
        return v

    def raw(self, n):
        v = self.d[self.o:self.o + n]
        self.o += n
        return v


def parse(data):
    r = Reader(data)
    if r.u(4) != 0x00FACADE:
        raise ValueError("not an export file")
    minor, major = r.u(1), r.u(1)
    cp = []
    for _ in range(r.u(2)):
        tag = r.u(1)
        if tag == 13:
            flags, name, mi, ma = r.u(1), r.u(2), r.u(1), r.u(1)
            cp.append(("pkg", flags, name, mi, ma, r.raw(r.u(1))))
        elif tag == 7:
            cp.append(("class", r.u(2)))
        elif tag == 3:
            cp.append(("int", r.u(4)))
        elif tag == 1:
            cp.append(("utf8", r.raw(r.u(2)).decode()))
        else:
            raise ValueError("constant pool tag %d" % tag)

    def utf(i):
        return cp[i][1]

    def cls_name(i):
        return utf(cp[i][1])

    this = r.u(2)
    if (major, minor) >= (2, 3):
        for _ in range(r.u(1)):
            r.u(2)
    p = cp[this]
    pkg = {"name": utf(p[2]), "aid": p[5], "minor": p[3], "major": p[4], "classes": []}
    for _ in range(r.u(1)):
        c = {"token": r.u(1), "flags": r.u(2)}
        c["name"] = cls_name(r.u(2))
        c["supers"] = [cls_name(r.u(2)) for _ in range(r.u(2))]
        c["ifaces"] = [cls_name(r.u(2)) for _ in range(r.u(1))]
        c["fields"] = []
        for _ in range(r.u(2)):
            f = {"token": r.u(1), "flags": r.u(2), "name": utf(r.u(2)), "desc": utf(r.u(2))}
            for _ in range(r.u(2)):
                r.u(2)
                r.raw(r.u(4))
            c["fields"].append(f)
        c["methods"] = []
        for _ in range(r.u(2)):
            c["methods"].append({"token": r.u(1), "flags": r.u(2), "name": utf(r.u(2)), "desc": utf(r.u(2))})
        if (major, minor) >= (2, 3):
            r.u(1)
        pkg["classes"].append(c)
    if r.o != len(data):
        raise ValueError("trailing bytes")
    return pkg


ACC_STATIC = 0x0008
ACC_INTERFACE = 0x0200


def find_export(roots, name):
    base = name.split("/")[-1]
    for root in roots:
        p = os.path.join(root, name, "javacard", base + ".exp")
        if os.path.exists(p):
            return p
    raise SystemExit("no export file for %s" % name)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("roots", nargs="+")
    ap.add_argument("--packages", nargs="+", required=True)
    a = ap.parse_args()

    pkgs = [parse(open(find_export(a.roots, n), "rb").read()) for n in a.packages]
    classes = []
    for pi, p in enumerate(pkgs):
        p["first"] = len(classes)
        for c in sorted(p["classes"], key=lambda c: c["token"]):
            c["pkg"] = pi
            classes.append(c)
    index = {c["name"]: i for i, c in enumerate(classes)}

    out = sys.stdout
    out.write("/* SPDX-License-Identifier: CC-BY-SA-4.0 */\n")
    out.write("/* made by utils/jc_exp2c.py from the export files of the packages; do not edit */\n\n")
    out.write('#include "jc_api.h"\n\n')
    for i, c in enumerate(classes):
        ms = []
        for m in c["methods"]:
            static = bool(m["flags"] & ACC_STATIC) or m["name"] == "<init>"
            ms.append((1 if static else 0, m["token"], m["name"] + m["desc"]))
        ms.sort()
        if ms:
            out.write("static const struct jc_api_method m%d[] = {\n" % i)
            for static, tok, sig in ms:
                out.write('\t{ %d, %d, "%s" },\n' % (tok, static, sig))
            out.write("};\n")
        fs = [f for f in c["fields"] if f["token"] != 0xFF]
        if fs:
            out.write("static const struct jc_api_field f%d[] = {\n" % i)
            for f in sorted(fs, key=lambda f: f["token"]):
                out.write('\t{ %d, %d, "%s", "%s" },\n' % (f["token"], 1 if f["flags"] & ACC_STATIC else 0,
                                                          f["name"], f["desc"]))
            out.write("};\n")
        ifs = [index[n] for n in c["ifaces"] if n in index]
        if len(ifs) != len(c["ifaces"]):
            raise SystemExit("%s: an interface of a package not given" % c["name"])
        if ifs:
            out.write("static const uint16_t i%d[] = { %s };\n" % (i, ", ".join(str(x) for x in ifs)))
    out.write("\nconst struct jc_api_class jc_api_classes[] = {\n")
    for i, c in enumerate(classes):
        sup = c["supers"][-1] if c["supers"] else None
        if sup is not None and sup not in index:
            raise SystemExit("%s: the superclass of a package not given" % c["name"])
        if c["flags"] & ACC_INTERFACE:
            sup = None
        vt = [m["token"] for m in c["methods"] if not (m["flags"] & ACC_STATIC) and m["name"] != "<init>"]
        st = [m["token"] for m in c["methods"] if (m["flags"] & ACC_STATIC) or m["name"] == "<init>"]
        nf = len([f for f in c["fields"] if f["token"] != 0xFF])
        nm = len(c["methods"])
        nif = len(c["ifaces"])
        out.write('\t{ .name = "%s", .pkg = %d, .token = %d, .flags = 0x%04x, .super = %d,\n' %
                  (c["name"], c["pkg"], c["token"], c["flags"], index[sup] if sup else -1))
        out.write("\t  .vt_count = %d, .st_count = %d, .n_methods = %d, .methods = %s, .n_fields = %d, "
                  ".fields = %s, .n_ifaces = %d, .ifaces = %s },\n" %
                  (max(vt) + 1 if vt else 0, max(st) + 1 if st else 0, nm, "m%d" % i if nm else "NULL", nf,
                   "f%d" % i if nf else "NULL", nif, "i%d" % i if nif else "NULL"))
    out.write("};\n\nconst struct jc_api_package jc_api_packages[] = {\n")
    for p in pkgs:
        aid = ", ".join("0x%02X" % b for b in p["aid"])
        out.write('\t{ .name = "%s", .aid = { %s }, .aid_len = %d, .major = %d, .minor = %d, .first = %d, '
                  ".count = %d },\n" % (p["name"], aid, len(p["aid"]), p["major"], p["minor"], p["first"],
                                        len(p["classes"])))
    out.write("};\n\nconst unsigned int jc_api_class_count = %d;\n" % len(classes))
    out.write("const unsigned int jc_api_package_count = %d;\n" % len(pkgs))


if __name__ == "__main__":
    main()
