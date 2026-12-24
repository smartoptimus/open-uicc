#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""The load file data block of CAP files as C arrays: the components in the
load order of the JCVM specification 6.3 (Header, Directory, Import,
Applet, Class, Method, StaticField, Export, ConstantPool, RefLocation,
StaticResources; no Descriptor, no Debug) inside tag 'C4', as LOAD carries
it (GlobalPlatform Card Specification 11.6.2.3).

    python3 -I cap2c.py NAME=file.cap [NAME=file.cap ...] > caps.h
"""
import sys
import zipfile

ORDER = ["Header", "Directory", "Import", "Applet", "Class", "Method", "StaticField", "Export", "ConstantPool",
         "RefLocation", "StaticResources"]


def block(path):
    z = zipfile.ZipFile(path)
    names = {n.split("/")[-1].split(".")[0].lower(): n for n in z.namelist() if "/javacard/" in n
             and (n.endswith(".cap") or n.endswith(".capx"))}
    data = b"".join(z.read(names[c.lower()]) for c in ORDER if c.lower() in names)
    n = len(data)
    if n < 0x80:
        hdr = bytes([0xC4, n])
    elif n < 0x100:
        hdr = bytes([0xC4, 0x81, n])
    elif n < 0x10000:
        hdr = bytes([0xC4, 0x82, n >> 8, n & 0xFF])
    else:
        hdr = bytes([0xC4, 0x83, n >> 16, (n >> 8) & 0xFF, n & 0xFF])
    return hdr + data


print("/* SPDX-License-Identifier: CC-BY-SA-4.0 */")
print("/* made by cap2c.py from the CAP files of the test applets */")
for arg in sys.argv[1:]:
    name, path = arg.split("=", 1)
    b = block(path)
    print("static const unsigned char %s[%d] __attribute__((unused)) = {" % (name, len(b)))
    for i in range(0, len(b), 16):
        print("\t" + " ".join("0x%02x," % x for x in b[i:i + 16]))
    print("};")
