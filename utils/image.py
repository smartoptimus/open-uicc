#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""Master images and the cards made from them, as in a card factory: one card
is personalized (profile/build.sh), its whole content is saved as an image,
the image is loaded into each new card, and a short script then writes what
belongs to that card alone.

  image.py pack   <tree> <image>
  image.py unpack <image> <tree>
  image.py info   <image>
  image.py card   --tree <tree> --iccid N --imsi N --k HEX (--opc HEX | --op HEX)
                  [--adm N] [--pin1 N] [--puk1 N] [--pin2 N] [--puk2 N] [--no-luhn]
                  --out <card.apdu> [--conf <master.conf> --conf-out <card.conf>]
  image.py clone  --build <build dir> --image <image> --cards <cards.csv>
                  --out <dir> [--conf <master.conf>] [--check] [--no-luhn]
                  [--set key=value]...

An image is a gzip'd tar of the profile tree with a manifest ('IMAGE'): the
format, the SHA-256 of the tree, the ICCID and IMSI of the master. The same
tree gives the same image byte for byte; unpack checks the SHA-256.

The master is packed before the end of the personalization, in the
initialization state of the MF (profile/build.sh with perso.apdu and without
lock.apdu): no access condition is checked yet, so all of a card's own
values can be written, and the card script ends with ACTIVATE FILE of the
MF. A card factory does the same: the image is taken before the card is
locked.

card writes the APDU script of one card for a card loaded with the image:
in the initialization state nothing to verify (an operational image: VERIFY
ADM with the master's ADM, $adm of the card description), then EF.ICCID,
EF.IMSI (of the USIM, and of DF_GSM when it is not linked to the USIM's), the
IMS identities of the ISIM when they are the ones derived from the IMSI (3GPP
TS 23.003 13.3, 13.4B, 13.2), K and OPc (in a001, and in a01f of the SIM when
the image has it), the PINs. The first
part uses only standard commands (ETSI TS 102 221, 3GPP TS 31.102/31.103)
and works on any card; the keys and the PINs are in this card's own files
(docs/configuration.md 1.3), a physical card's COS has its own way for them.
At the end, ACTIVATE FILE of the MF. With --conf the card description of the new card is written too, for
uicc-test.

clone does that for each line of a CSV file (header: iccid, imsi, k or ki,
opc or op; optional adm, pin1, puk1, pin2, puk2): <out>/<ICCID>/ gets the
tree, card.apdu, card.conf and the log. --check runs the card tests with
card.conf on a copy of each new card (the copy, because AKA and OTA move the
counters forward); --set changes a value of the card description for the
tests, as in uicc-test.
"""

import argparse
import csv
import gzip
import hashlib
import io
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import tree  # noqa: E402

FORMAT = "open-uicc image 1"
MANIFEST = "IMAGE"
USIM_AID = bytes.fromhex("a0000000871002")
ISIM_AID = bytes.fromhex("a0000000871004")


class Error(Exception):
    pass


# ------------------------------------------------------------------ images

def tree_files(root):
    """the paths of the tree, relative, sorted; files only"""
    out = []
    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            raise Error(f"{p}: a link in the tree")
        if p.is_file():
            out.append(p.relative_to(root).as_posix())
    return out


def tree_hash(root):
    h = hashlib.sha256()
    for rel in tree_files(root):
        data = (root / rel).read_bytes()
        h.update(rel.encode() + b"\0" + len(data).to_bytes(8, "big") + data)
    return h.hexdigest()


def identity(root):
    """ICCID and IMSI of a tree, '' when not there"""
    iccid = imsi = ""
    try:
        iccid = tree.bcd(tree.read_hex(root / "3f00/2fe2"))
    except (OSError, ValueError):
        pass
    usim = find_adf(root, USIM_AID)
    if usim:
        try:
            imsi = decode_imsi(tree.read_hex(usim / "6f07"))
        except (OSError, ValueError):
            pass
    return iccid, imsi


def mf_state(root):
    """the life cycle status of the MF ('8A' of its FCP; TS 102 221 11.1.1.4.9)"""
    v = tree.File(root / "3f00", root).fcp.get(0x8A, b"")
    return v[0] if v else None


STATES = {0x01: "creation", 0x03: "initialization", 0x05: "operational (activated)",
          0x04: "operational (deactivated)", 0x0C: "terminated"}


def used_state(root):
    """files that show the card was used: SQN state not at 0"""
    out = []
    for i in range(32):
        p = root / f"3f00/a1{i:02x}"
        if p.exists() and any(tree.read_hex(p)):
            out.append(p.name)
    return out


def cmd_pack(src, image, allow_used=False):
    if not (src / "3f00").is_dir():
        raise Error(f"{src}: no 3f00, not a profile tree")
    used = used_state(src)
    if used and not allow_used:
        raise Error(f"{src}: SQN state not at 0 in {', '.join(used)}: the card was used "
                    "(--allow-used to pack it anyway)")
    iccid, imsi = identity(src)
    state = STATES.get(mf_state(src), "?")
    manifest = (f"format: {FORMAT}\ntree-sha256: {tree_hash(src)}\n"
                f"iccid: {iccid}\nimsi: {imsi}\nstate: {state}\n").encode()
    if mf_state(src) != 0x03:
        print(f"note: the card is {state}, not in the initialization state: the card script "
              "needs ADM, and files that ADM may not update (EF.ICCID) stay as they are", file=sys.stderr)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as t:
        def add(name, data):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            t.addfile(info, io.BytesIO(data))
        add(MANIFEST, manifest)
        for rel in tree_files(src):
            add("tree/" + rel, (src / rel).read_bytes())
    with open(image, "wb") as f, gzip.GzipFile(filename="", mode="wb", fileobj=f, mtime=0) as g:
        g.write(raw.getvalue())
    print(f"{image}: sha256 {hashlib.sha256(pathlib.Path(image).read_bytes()).hexdigest()}")
    return 0


def read_image(image):
    """(manifest dict, {relative path: bytes})"""
    try:
        with tarfile.open(image, mode="r:gz") as t:
            manifest, files = None, {}
            for m in t.getmembers():
                if not m.isfile():
                    raise Error(f"{image}: {m.name}: not a plain file")
                parts = m.name.split("/")
                if m.name == MANIFEST:
                    manifest = t.extractfile(m).read().decode()
                    continue
                if parts[0] != "tree" or len(parts) < 2 or any(p in ("", ".", "..") for p in parts):
                    raise Error(f"{image}: {m.name}: a path outside the tree")
                files["/".join(parts[1:])] = t.extractfile(m).read()
    except (tarfile.TarError, OSError, EOFError) as e:
        raise Error(f"{image}: {e}")
    if manifest is None:
        raise Error(f"{image}: no {MANIFEST}")
    fields = dict(line.split(": ", 1) for line in manifest.splitlines() if ": " in line)
    if fields.get("format") != FORMAT:
        raise Error(f"{image}: format {fields.get('format')!r}, not {FORMAT!r}")
    return fields, files


def cmd_unpack(image, dst):
    fields, files = read_image(image)
    if dst.exists():
        raise Error(f"{dst} exists")
    dst.mkdir(parents=True)
    for rel, data in files.items():
        p = dst / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    if tree_hash(dst) != fields.get("tree-sha256"):
        shutil.rmtree(dst)
        raise Error(f"{image}: the tree does not match its SHA-256")
    return 0


def cmd_info(image):
    fields, files = read_image(image)
    print(f"image:  {image}")
    print(f"sha256: {hashlib.sha256(pathlib.Path(image).read_bytes()).hexdigest()}")
    print(f"tree:   {fields.get('tree-sha256')} ({len(files)} files)")
    print(f"ICCID:  {fields.get('iccid')}")
    print(f"IMSI:   {fields.get('imsi')}")
    print(f"state:  {fields.get('state')}")
    return 0


# ------------------------------------------------------- values of a card

def digits(name, value, lengths):
    if not value.isdigit() or len(value) not in lengths:
        raise Error(f"{name} {value!r}: {min(lengths)} to {max(lengths)} digits")
    return value


def luhn_ok(number):
    total = 0
    for i, c in enumerate(reversed(number)):
        d = int(c)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def key(name, value):
    try:
        b = bytes.fromhex(value)
    except ValueError:
        b = b""
    if len(b) != 16:
        raise Error(f"{name}: 16 bytes as 32 hex digits")
    return b


def swapped_bcd(number, size):
    """digits as swapped BCD, F filled to size bytes"""
    s = number + "F" * (2 * size - len(number))
    return bytes(int(s[i + 1] + s[i], 16) for i in range(0, len(s), 2))


def encode_imsi(imsi, size):
    """EF.IMSI (3GPP TS 31.102 4.2.2): length, then the parity nibble and
    the digits as swapped BCD"""
    nibbles = ("9" if len(imsi) % 2 else "1") + imsi
    data = swapped_bcd(nibbles, (len(nibbles) + 1) // 2)
    out = bytes([len(data)]) + data
    if len(out) > size:
        raise Error(f"IMSI {imsi}: longer than EF.IMSI ({size} bytes)")
    return out + b"\xff" * (size - len(out))


def decode_imsi(data):
    if not data or data[0] == 0xFF or data[0] > len(data) - 1:
        return ""
    return tree.bcd(data[1:1 + data[0]])[1:]


def pin_value(name, value, lengths):
    digits(name, value, lengths)
    return value.encode() + b"\xff" * (8 - len(value))


# -------------------------------------------------------------- the tree

def find_adf(root, aid_prefix):
    """the directory of the ADF whose DF name starts with aid_prefix"""
    for d in sorted((root / "3f00").iterdir()):
        if not d.is_dir():
            continue
        f = tree.File(d, root)
        if f.fcp.get(0x84, b"").startswith(aid_prefix):
            return d
    return None


def ims_names(imsi, mnc_len):
    mcc, mnc = imsi[:3], imsi[3:3 + mnc_len].rjust(3, "0")
    domain = f"ims.mnc{mnc}.mcc{mcc}.3gppnetwork.org"
    return {"6f02": f"{imsi}@{domain}", "6f04": f"sip:{imsi}@{domain}", "6f03": domain}


def tlv80(text, size):
    v = text.encode()
    out = bytes([0x80, len(v)]) + v
    if len(out) > size:
        raise Error(f"{text}: longer than the file ({size} bytes)")
    return out + b"\xff" * (size - len(out))


def records(f, data):
    d = f.descriptor()
    if d and d[0] & 0x07 in (2, 6):
        return [data[i * d[1]:(i + 1) * d[1]] for i in range(d[2])]
    return None


class Script:
    def __init__(self):
        self.lines = []

    def comment(self, text=""):
        self.lines += [f"# {t}".rstrip() for t in text.split("\n")]

    def apdu(self, hdr, data=b"", expect="9000"):
        lc = f" {len(data):02X} {data.hex().upper()}" if data else ""
        self.lines += [f"> {hdr}{lc}", f"< {expect}"]

    def select_mf(self):
        self.apdu("00A4 000C", bytes.fromhex("3f00"))

    def select(self, fid):
        self.apdu("00A4 000C", bytes.fromhex(fid))

    def select_adf(self, aid):
        self.apdu("00A4 040C", aid)

    def update(self, f, data, readback):
        recs = records(f, data)
        if recs is None:
            for off in range(0, len(data), 0x80):
                self.apdu(f"00D6 {off:04X}", data[off:off + 0x80])
            if readback:
                for off in range(0, len(data), 0x80):
                    part = data[off:off + 0x80]
                    self.lines += [f"> 00B0 {off:04X} {len(part):02X}", f"< {part.hex().upper()} 9000"]
        else:
            for i, r in enumerate(recs, 1):
                self.apdu(f"00DC {i:02X}04", r)
            if readback:
                for i, r in enumerate(recs, 1):
                    self.lines += [f"> 00B2 {i:02X}04 {len(r):02X}", f"< {r.hex().upper()} 9000"]


def card_script(root, v):
    """(script text, [notes]) for the values v of one card"""
    notes = []
    mf = root / "3f00"
    usim = find_adf(root, USIM_AID)
    if not usim:
        raise Error(f"{root}: no ADF.USIM")
    isim = find_adf(root, ISIM_AID)
    ad = tree.read_hex(usim / "6fad") if (usim / "6fad").exists() else b""
    mnc_len = ad[3] & 0x0F if len(ad) >= 4 and ad[3] & 0x0F in (2, 3) else 2
    old_imsi = decode_imsi(tree.read_hex(usim / "6f07"))

    s = Script()
    s.comment("SPDX-License-Identifier: CC-BY-SA-4.0\n\n"
              f"The values of one card, for a card loaded with the master image.\n"
              f"ICCID {v['iccid']}, IMSI {v['imsi']}.\n"
              "This script holds the card's keys: keep it as secret as the keys.")
    s.lines.append("")
    init = mf_state(root) == 0x03
    if init:
        s.comment("The card is in the initialization state: no access condition is checked\n"
                  "until the MF is activated at the end.")
    else:
        s.comment("The card is operational: ADM of the master image ($adm of the card description)")
        s.lines += ["> 0020 000A 08 $adm", "< 9000"]
    s.lines.append("")

    s.comment("=" * 74 + "\nStandard files (ETSI TS 102 221, 3GPP TS 31.102, 31.103): any card\n" + "=" * 74)
    f = tree.File(mf / "2fe2", root)
    s.comment(f"/3f00/2fe2  EF.ICCID: {v['iccid']}")
    s.select_mf()
    s.select("2fe2")
    s.update(f, swapped_bcd(v["iccid"], f.size() or 10), True)

    aid = tree.File(usim, root).fcp[0x84]
    f = tree.File(usim / "6f07", root)
    s.comment(f"ADF.USIM, EF.IMSI: {v['imsi']} (MCC {v['imsi'][:3]}, MNC {v['imsi'][3:3 + mnc_len]})")
    s.select_adf(aid)
    s.select("6f07")
    s.update(f, encode_imsi(v["imsi"], f.size() or 9), True)

    if (mf / "7f20" / "6f07").exists():
        f = tree.File(mf / "7f20" / "6f07", root)
        s.comment(f"DF_GSM, EF.IMSI: {v['imsi']} (3GPP TS 51.011 10.3.2)")
        s.select_mf()
        s.select("7f20")
        s.select("6f07")
        s.update(f, encode_imsi(v["imsi"], f.size() or 9), True)

    if isim:
        old, new = ims_names(old_imsi, mnc_len), ims_names(v["imsi"], mnc_len)
        names = {"6f02": "EF.IMPI", "6f04": "EF.IMPU", "6f03": "EF.DOMAIN"}
        changes = []
        for fid in ("6f02", "6f04", "6f03"):
            p = isim / fid
            if not p.exists():
                continue
            f = tree.File(p, root)
            data = tree.read_hex(p)
            recs = records(f, data)
            parts = recs if recs is not None else [data]
            out, changed = [], False
            for part in parts:
                tl = tree.tlv_list(part) if part and part[0] == 0x80 else []
                if tl and tl[0][1].decode(errors="replace") == old[fid]:
                    out.append(tlv80(new[fid], len(part)))
                    changed = True
                else:
                    out.append(part)
            if changed:
                changes.append((fid, f, b"".join(out)))
            elif any(p and p[0] == 0x80 for p in parts):
                notes.append(f"ISIM {names[fid]}: not derived from the IMSI of the image, kept")
        if changes:
            s.comment("ADF.ISIM: the IMS identities derived from the IMSI (TS 23.003 13.3, 13.4B, 13.2)")
            s.select_adf(tree.File(isim, root).fcp[0x84])
            for fid, f, data in changes:
                s.comment(f"{names[fid]}: {new[fid]}")
                s.select(fid)
                s.update(f, data, True)

    s.lines.append("")
    s.comment("=" * 74 + "\nKeys and PINs in this card's own files (docs/configuration.md 1.3).\n"
              "A physical card's COS has its own commands or files for them.\n" + "=" * 74)
    a001 = tree.read_hex(mf / "a001")
    alg = a001[33] if len(a001) > 33 else 0
    if alg != 0:
        raise Error(f"{root}: a001 names Tuak; only MILENAGE is supported here")
    flag, second = (b"\x01", v["op"]) if v.get("op") else (b"\x00", v["opc"])
    s.comment("/3f00/a001  K and " + ("OP" if v.get("op") else "OPc") + ", MILENAGE")
    s.select_mf()
    s.select("a001")
    s.update(tree.File(mf / "a001", root), v["k"] + second + flag + bytes([alg])[:len(a001) - 33], False)
    if (mf / "a01f").exists():
        a01f = tree.read_hex(mf / "a01f")
        if len(a01f) > 33 and a01f[33] not in (0, 4):
            raise Error(f"{root}: a01f names another algorithm than MILENAGE or COMP128-1; not supported here")
        s.comment("/3f00/a01f  the same K and " + ("OP" if v.get("op") else "OPc") +
                  " for the SIM's RUN GSM ALGORITHM (its options kept)")
        s.select("a01f")
        s.update(tree.File(mf / "a01f", root), v["k"] + second + flag + a01f[33:], False)

    a003 = tree.File(mf / "a003", root)
    old = tree.read_hex(mf / "a003")
    recs = records(a003, old)
    new_recs = []
    for r in recs:
        r = bytearray(r)
        which = {0x01: ("pin1", "puk1"), 0x81: ("pin2", "puk2"), 0x0A: ("adm", None)}.get(r[5])
        if which:
            pin, puk = which
            if v.get(pin):
                r[6:14] = v[pin]
                r[2] = 0
            if puk and v.get(puk):
                r[14:22] = v[puk]
                r[4] = 0
        new_recs.append(bytes(r))
    if new_recs != recs:
        s.comment("/3f00/a003  PIN1, PIN2, ADM (the ADM record last)")
        s.select("a003")
        # the ADM record last
        order = sorted(range(len(recs)), key=lambda i: recs[i][5] == 0x0A)
        for i in order:
            if new_recs[i] != recs[i]:
                s.apdu(f"00DC {i + 1:02X}04", new_recs[i])
    if init:
        s.lines.append("")
        s.comment("=" * 74 + "\nThe end: ACTIVATE FILE of the MF, the card becomes operational\n" + "=" * 74)
        s.select_mf()
        s.apdu("0044 0000", bytes.fromhex("3f00"))
    s.lines.append("")
    return "\n".join(s.lines), notes


def card_conf(master, v):
    """the card description of the new card from the master's"""
    repl = {"iccid": v["iccid"], "imsi": v["imsi"], "k": v["k"].hex()}
    if v.get("op"):
        repl["op"] = v["op"].hex()
    else:
        repl["opc"] = v["opc"].hex()
    for name in ("adm", "pin1", "puk1"):
        if v.get(name):
            repl[name] = v[name].hex()
    out, seen = [], set()
    for line in master.read_text().splitlines():
        k = line.split("=", 1)[0].strip() if "=" in line and not line.lstrip().startswith("#") else None
        if k == "name":
            out.append(f"name = card {v['iccid']}")
        elif k in ("opc", "op") and k not in repl:
            continue
        elif k in repl:
            out.append(f"{k} = {repl[k]}")
            seen.add(k)
        else:
            out.append(line)
    out += [f"{k} = {val}" for k, val in repl.items() if k not in seen]
    return "\n".join(out) + "\n"


def values(raw, no_luhn):
    """checked and encoded values of one card from strings"""
    v = {}
    v["iccid"] = digits("ICCID", raw["iccid"], range(18, 21))
    if not no_luhn and not luhn_ok(v["iccid"]):
        raise Error(f"ICCID {v['iccid']}: Luhn check digit wrong (--no-luhn to allow it)")
    v["imsi"] = digits("IMSI", raw["imsi"], range(6, 16))
    v["k"] = key("K", raw["k"])
    if bool(raw.get("opc")) == bool(raw.get("op")):
        raise Error("give OPc or OP, one of them")
    if raw.get("opc"):
        v["opc"] = key("OPc", raw["opc"])
    else:
        v["op"] = key("OP", raw["op"])
    for name, lengths in (("adm", range(4, 9)), ("pin1", range(4, 9)), ("pin2", range(4, 9)),
                          ("puk1", range(8, 9)), ("puk2", range(8, 9))):
        if raw.get(name):
            v[name] = pin_value(name.upper(), raw[name], lengths)
    return v


def cmd_card(args):
    v = values(vars(args), args.no_luhn)
    text, notes = card_script(args.tree, v)
    args.out.write_text(text)
    for n in notes:
        print(f"note: {n}", file=sys.stderr)
    if args.conf:
        if not args.conf_out:
            raise Error("--conf needs --conf-out")
        args.conf_out.write_text(card_conf(args.conf, v))
    return 0


# ------------------------------------------------------------------ clone

def run(cmd, log):
    with open(log, "w") as f:
        return subprocess.run(cmd, stdout=f, stderr=subprocess.STDOUT).returncode


def cmd_clone(args):
    uicc_test = args.build / "tests/card/uicc-test"
    if not uicc_test.exists():
        raise Error(f"{uicc_test}: not built")
    conf = args.conf or pathlib.Path(__file__).resolve().parent.parent / "tests/card/profiles/softsim.conf"
    fields, _ = read_image(args.image)
    with open(args.cards, newline="") as f:
        rows = [{k.strip().lower(): (val or "").strip() for k, val in r.items()} for r in csv.DictReader(f)]
    for r in rows:
        if "ki" in r and "k" not in r:
            r["k"] = r.pop("ki")
    print(f"image {args.image}: master ICCID {fields.get('iccid')}, {len(rows)} cards")
    args.out.mkdir(parents=True, exist_ok=True)
    failed = 0
    for n, r in enumerate(rows, 1):
        try:
            v = values(r, args.no_luhn)
            d = args.out / v["iccid"]
            if d.exists():
                raise Error(f"{d} exists")
            d.mkdir()
            cmd_unpack(args.image, d / "files")
            text, notes = card_script(d / "files", v)
            (d / "card.apdu").write_text(text)
            (d / "card.conf").write_text(card_conf(conf, v))
            rc = run([str(uicc_test), "--card", f"sim:{d / 'files'}", "--conf", str(conf), "--modify",
                      str(d / "card.apdu")], d / "perso.log")
            if rc:
                raise Error(f"the card script failed, see {d / 'perso.log'}")
            if identity(d / "files") != (v["iccid"], v["imsi"]):
                raise Error("ICCID or IMSI not on the card after the script")
            result = "made"
            if args.check:
                with tempfile.TemporaryDirectory() as tmp:
                    shutil.copytree(d / "files", pathlib.Path(tmp) / "files")
                    sets = [x for kv in args.set for x in ("--set", kv)]
                    rc = run([str(uicc_test), "--card", f"sim:{pathlib.Path(tmp) / 'files'}",
                              "--conf", str(d / "card.conf")] + sets, d / "check.log")
                if rc:
                    raise Error(f"the card tests failed, see {d / 'check.log'}")
                result = "made, tests passed"
            print(f"ok {n} {v['iccid']} IMSI {v['imsi']}: {result}" +
                  "".join(f"\n# note: {x}" for x in notes))
        except Error as e:
            failed += 1
            print(f"not ok {n} {r.get('iccid', '?')}: {e}")
    print(f"{len(rows) - failed} of {len(rows)} cards made")
    return 1 if failed else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("pack")
    p.add_argument("tree", type=pathlib.Path)
    p.add_argument("image", type=pathlib.Path)
    p.add_argument("--allow-used", action="store_true")
    p = sub.add_parser("unpack")
    p.add_argument("image", type=pathlib.Path)
    p.add_argument("tree", type=pathlib.Path)
    p = sub.add_parser("info")
    p.add_argument("image", type=pathlib.Path)
    p = sub.add_parser("card")
    p.add_argument("--tree", type=pathlib.Path, required=True)
    for name in ("iccid", "imsi", "k"):
        p.add_argument(f"--{name}", required=True)
    for name in ("opc", "op", "adm", "pin1", "puk1", "pin2", "puk2"):
        p.add_argument(f"--{name}")
    p.add_argument("--no-luhn", action="store_true")
    p.add_argument("--out", type=pathlib.Path, required=True)
    p.add_argument("--conf", type=pathlib.Path)
    p.add_argument("--conf-out", type=pathlib.Path)
    p = sub.add_parser("clone")
    p.add_argument("--build", type=pathlib.Path, required=True)
    p.add_argument("--image", type=pathlib.Path, required=True)
    p.add_argument("--cards", type=pathlib.Path, required=True)
    p.add_argument("--out", type=pathlib.Path, required=True)
    p.add_argument("--conf", type=pathlib.Path)
    p.add_argument("--check", action="store_true")
    p.add_argument("--no-luhn", action="store_true")
    p.add_argument("--set", action="append", default=[], metavar="key=value")
    args = ap.parse_args()
    try:
        if args.command == "pack":
            return cmd_pack(args.tree, args.image, args.allow_used)
        if args.command == "unpack":
            return cmd_unpack(args.image, args.tree)
        if args.command == "info":
            return cmd_info(args.image)
        if args.command == "card":
            return cmd_card(args)
        return cmd_clone(args)
    except Error as e:
        print(f"image.py: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
