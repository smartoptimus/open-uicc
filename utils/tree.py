#!/usr/bin/env python3
# SPDX-License-Identifier: CC-BY-SA-4.0
"""The profile tree (files/, docs/configuration.md section 1): list it, check
it, render it as C arrays for a ROM image, or write the APDU script that
personalizes a blank card into it.

  tree.py list    [--tree files]
  tree.py check   [--tree files]
  tree.py c-array --mode bin|hex --out <file.c> [--tree files]
  tree.py perso   --out <file.apdu> [--tree files] [--no-lock]

A directory is a DF; next to every file <fid> or directory <fid> is
<fid>.def with its FCP as hex text (the SQN files a101..a120 share
a100.def); an EF's content is hex text. A link EF (file body sharing: '93' in
'A5' of its FCP, the path of its data EF from the MF; '92' of the data EF
counts its link EFs) has only its <fid>.def and the content of the data
EF. In each DF 5f100001 is the SFI table: 2 bytes per SFI
1..31, the FID or FFFF.

check finds what the card would refuse or get wrong at run time: an FCP that
is no BER-TLV '62' template, an FID that differs from the file name, content
of another length than the FCP says, an SFI ('88') that disagrees with the
table of its DF, an access rule reference ('8B') to an EF.ARR record that is
not there, a link to an EF that is not there, is a link EF itself or has
another structure or size, a count of link EFs that is wrong.
"""

import argparse
import pathlib
import signal
import sys

SFI_TABLE = "5f100001"


def tlv_list(data):
    """[(tag, value)] of a BER-TLV sequence (1 or 2 byte tags, short and
    '81'/'82' lengths); trailing 'FF' is padding. ValueError if malformed."""
    out, i = [], 0
    while i < len(data):
        if data[i] == 0xFF and all(b == 0xFF for b in data[i:]):
            break
        tag = data[i]
        i += 1
        if tag & 0x1F == 0x1F:
            if i >= len(data):
                raise ValueError("cut tag")
            tag = tag << 8 | data[i]
            i += 1
        if i >= len(data):
            raise ValueError("no length")
        n = data[i]
        i += 1
        if n == 0x81 or n == 0x82:
            k = n - 0x80
            if i + k > len(data):
                raise ValueError("cut length")
            n = int.from_bytes(data[i:i + k], "big")
            i += k
        elif n > 0x80:
            raise ValueError("length form")
        if i + n > len(data):
            raise ValueError("value past the end")
        out.append((tag, data[i:i + n]))
        i += n
    return out


def read_hex(path):
    text = path.read_text().strip()
    return bytes.fromhex(text)


class File:
    def __init__(self, path, root):
        self.path = path
        self.name = "/" + str(path.relative_to(root))
        self.fid = path.name
        self.is_df = path.is_dir()
        self.fcp = {}
        self.error = None
        self.shared_def = False
        definition = path.parent / (path.name + ".def")
        # the SQN files a101..a120 share the FCP a100.def
        if not definition.exists() and len(path.name) == 4 and path.name.startswith("a1"):
            definition = path.parent / "a100.def"
            self.shared_def = True
        self.link = None
        self.links, self.deleted = 0, False
        try:
            outer = tlv_list(read_hex(definition))
            if not outer or outer[0][0] != 0x62:
                raise ValueError("no FCP template '62'")
            self.fcp = dict(tlv_list(outer[0][1]))
            # file body sharing ('A5'): a link EF has the path of its data
            # EF from the MF in '93', a data EF its number of link EFs and
            # flags in '92'
            a5 = dict(tlv_list(self.fcp.get(0xA5, b"")))
            link = a5.get(0x93)
            if link is not None:
                if not link or len(link) % 2:
                    raise ValueError("link path '93' of an odd length")
                self.link = [link[i:i + 2].hex() for i in range(0, len(link), 2)]
            state = a5.get(0x92, b"\x00\x00")
            self.links, self.deleted = (state[0], bool(state[1] & 1)) if len(state) == 2 else (0, False)
        except (ValueError, OSError) as e:
            self.error = f"FCP: {e}"
        self.root = root

    def content(self):
        """the host file of the content: that of the data EF of a link EF"""
        if self.link:
            return self.root.joinpath("3f00", *self.link)
        return self.path

    def descriptor(self):
        d = self.fcp.get(0x82, b"")
        if len(d) < 2:
            return None
        rec = int.from_bytes(d[2:4], "big") if len(d) >= 5 else 0
        nrec = d[4] if len(d) >= 5 else 0
        return d[0], rec, nrec

    def size(self):
        """the content size the FCP gives, None for a DF or BER-TLV EF"""
        d = self.descriptor()
        if self.is_df or not d:
            return None
        if d[0] & 0x07 in (2, 6):
            return d[1] * d[2]
        if d[0] == 0x39:
            return None
        s = self.fcp.get(0x80)
        return int.from_bytes(s, "big") if s else None

    def sfi(self):
        v = self.fcp.get(0x88)
        if v is None:
            return None
        return v[0] >> 3 if v else 0


def walk(root):
    files = []
    for p in sorted(root.rglob("*")):
        if p.suffix == ".def":
            # a link EF has its FCP only
            stem = p.with_suffix("")
            if not stem.exists() and len(stem.name) == 4 and stem.name != "a100":
                files.append(File(stem, root))
            continue
        files.append(File(p, root))
    return files


def structure(f):
    if f.is_df:
        return "DF"
    d = f.descriptor()
    if not d:
        return "?"
    return {1: "transparent", 2: "linear fixed", 6: "cyclic"}.get(d[0] & 0x07, "BER-TLV" if d[0] == 0x39 else "?")


def cmd_list(root):
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    for f in walk(root):
        sfi = f.sfi()
        arr = f.fcp.get(0x8B, b"").hex() or "-"
        d = f.descriptor()
        rec = f" {d[2]}x{d[1]}" if d and d[0] & 0x07 in (2, 6) else ""
        print(f"{f.name:28} {structure(f):12}{rec:9} size {f.size() if f.size() is not None else '-':>5} "
              f"sfi {sfi if sfi else '-':>2} arr {arr}")
    return 0


def arr_records(root, df_path):
    """records of the EF.ARR that files of df_path refer to: 2F06 under the
    MF, 6F06 in an ADF"""
    out = {}
    for candidate in (df_path / "6f06", df_path / "2f06", root / "3f00" / "2f06"):
        if candidate.is_file():
            f = File(candidate, root)
            d = f.descriptor()
            if d and d[1]:
                data = read_hex(candidate)
                out = {i + 1: data[i * d[1]:(i + 1) * d[1]] for i in range(len(data) // d[1])}
            return candidate.name, out
    return None, out


def cmd_check(root):
    errors = []
    for f in walk(root):
        if f.error:
            errors.append(f"{f.name}: {f.error}")
            continue
        fid = f.fcp.get(0x83, b"").hex()
        if fid != f.fid and not f.shared_def:
            errors.append(f"{f.name}: FCP FID {fid or 'missing'}")
        if f.link:
            target = f.content()
            if not target.is_file():
                errors.append(f"{f.name}: linked to /{'/'.join(['3f00'] + f.link)}, not there")
                continue
            if File(target, root).link:
                errors.append(f"{f.name}: linked to a link EF")
            if File(target, root).descriptor() != f.descriptor():
                errors.append(f"{f.name}: another structure than the EF it is linked to")
            if File(target, root).size() != f.size():
                errors.append(f"{f.name}: another size than the EF it is linked to")
        if not f.is_df:
            try:
                n = len(read_hex(f.content()))
            except (ValueError, OSError):
                errors.append(f"{f.name}: content is no hex text")
                continue
            if f.size() is not None and n != f.size():
                errors.append(f"{f.name}: {n} bytes, FCP says {f.size()}")
        # the access rule reference: EF.ARR FID and record, or EF.ARR FID
        # and pairs of SE ID and record (TS 102 221 table 9.0c)
        ref = f.fcp.get(0x8B)
        if ref is not None and len(ref) >= 3:
            if len(ref) == 3:
                records = [ref[2]]
            elif len(ref) % 2 == 0:
                records = list(ref[3::2])
            else:
                errors.append(f"{f.name}: access rule reference of {len(ref)} bytes")
                continue
            df = f.path if f.is_df else f.path.parent
            arr_name, recs = arr_records(root, df if f.is_df else f.path.parent)
            if arr_name != ref[:2].hex() and ref[:2].hex() not in ("2f06", "6f06"):
                errors.append(f"{f.name}: rule in {ref[:2].hex()}, which is no EF.ARR")
            else:
                for r in records:
                    if recs and r not in recs:
                        errors.append(f"{f.name}: EF.ARR record {r} is not there")
    # the number of link EFs of each data EF ('92')
    all_files = walk(root)
    using = {}
    for f in all_files:
        if f.link:
            key = "/" + "/".join(["3f00"] + f.link)
            using[key] = using.get(key, 0) + 1
    for f in all_files:
        if f.links != using.get(f.name, 0):
            errors.append(f"{f.name}: '92' gives {f.links} link EFs, {using.get(f.name, 0)} name it")
    # SFI tables against the '88' objects
    for table in sorted(root.rglob(SFI_TABLE)):
        df = table.parent
        data = read_hex(table)
        by_sfi = {i + 1: data[2 * i:2 * i + 2].hex() for i in range(len(data) // 2)}
        for f in walk(root):
            if f.is_df or f.path.parent != df or f.fid == SFI_TABLE:
                continue
            sfi = f.sfi()
            if sfi:
                if by_sfi.get(sfi) != f.fid:
                    errors.append(f"{f.name}: SFI {sfi:02X}, table of {df.name} has {by_sfi.get(sfi)}")
        for sfi, fid in by_sfi.items():
            if fid != "ffff":
                p = df / fid
                if not p.exists():
                    errors.append(f"/{table.relative_to(root)}: SFI {sfi:02X} names {fid}, not there")
                elif File(p, root).sfi() != sfi:
                    errors.append(f"/{table.relative_to(root)}: SFI {sfi:02X} names {fid}, its FCP has another")
    for e in errors:
        print(e)
    print(f"{root}: {'OK' if not errors else str(len(errors)) + ' problems'}")
    return 1 if errors else 0


def c_name(name):
    return "f" + name.replace("/", "_").replace(".", "_")


def cmd_c_array(root, mode, out):
    """the tree as C arrays (ss_static_files_<mode>.h): directories, then
    every file with its bytes (bin) or its hex text (hex)"""
    dirs = sorted("/" + str(p.relative_to(root)) for p in root.rglob("*") if p.is_dir())
    files = sorted("/" + str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())
    lines = [f'/* Generated by utils/tree.py c-array --mode {mode} from the profile tree. */',
             f'#include "ss_static_files_{mode}.h"', ""]
    lines.append("const ss_dir_t ss_dirs_arr[] = {")
    lines += [f'\t{{ .name = "{d}" }},' for d in dirs]
    lines.append("};")
    for name in files:
        text = (root / name[1:]).read_text().strip()
        if mode == "bin":
            data = bytes.fromhex(text)
            body = ", ".join(f"0x{b:02x}" for b in data) if data else "0"
            lines.append(f"static const uint8_t {c_name(name)}[] = {{ {body} }};")
        else:
            lines.append(f'static const char {c_name(name)}[] = "{text}";')
    lines.append("const ss_file_t ss_files_arr[] = {")
    for name in files:
        text = (root / name[1:]).read_text().strip()
        size = len(bytes.fromhex(text)) if mode == "bin" else len(text)
        lines.append(f'\t{{ .name = "{name}", .data = (const uint8_t *){c_name(name)}, .size = {size} }},')
    lines.append("};")
    lines.append(f"const uint32_t ss_files_len = {len(files)};")
    lines.append(f"const uint32_t ss_dirs_len = {len(dirs)};")
    lines.append("const ss_file_t *ss_files = ss_files_arr;")
    lines.append("const ss_dir_t *ss_dirs = ss_dirs_arr;")
    pathlib.Path(out).write_text("\n".join(lines) + "\n")
    return 0


# Names of the files, for the comments of a personalization script
NAMES = {
    "2f00": "EF.DIR, applications (TS 102 221 13.1)",
    "2f05": "EF.PL, preferred languages (TS 102 221 13.5)",
    "2f06": "EF.ARR, access rules (TS 102 221 13.4)",
    "2f08": "EF.UMPC, UICC maximum power consumption (TS 102 221 13.6)",
    "2fe2": "EF.ICCID (TS 102 221 13.2)",
    "7f10": "DF.TELECOM (TS 102 222 7)",
    "6f53": "EF.RMA, remote management actions (TS 102 222 7.2)",
    "6f54": "EF.SUME, SET UP MENU elements (TS 102 222 7.1)",
    "7f20": "DF_GSM (3GPP TS 51.011 10.3)",
    "7ff0": "ADF.USIM (3GPP TS 31.102)",
    "7ff1": "ADF.ISIM (3GPP TS 31.103)",
    "5fc0": "DF.5GS (TS 31.102 4.4.11)",
    "a001": "K, OPc, algorithm (internal)",
    "a003": "PIN, PUK and ADM values and counters (internal)",
    "a004": "OTA TAR records with KIc, KID (internal)",
    "a005": "OTA counters (internal)",
    "a006": "GlobalPlatform card life cycle (internal)",
    "a007": "application registry (internal)",
    "a008": "SCP03 key sets of the ISD (internal)",
    "a009": "state stored by SUSPEND UICC (internal)",
    "a00a": "SUCI protection schemes and home network keys (internal)",
    "a00b": "Tuak keys and lengths (internal)",
    "a00c": "toolkit registry (internal)",
    "a00d": "access domains (internal)",
    "a00e": "RFM bindings, TAR to file system (internal)",
    "a00f": "OTA key sets of the ISD (internal)",
    "a010": "Script Chaining context kept across a reset (internal)",
    "a011": "service identifiers of toolkit applications (internal)",
    "a01d": "icons and text attributes of toolkit menu entries (internal)",
    "a01e": "historical bytes of the ATR set by an application (internal)",
    "a01f": "K, OPc, algorithm of the SIM's RUN GSM ALGORITHM (internal)",
    "a020": "key sets of the Supplementary Security Domains (internal)",
    "a021": "security domains of the load files (internal)",
    "a120": "SQN: largest accepted jump, delta (internal)",
}
USIM_NAMES = {
    "6f05": "EF.LI", "6f06": "EF.ARR", "6f07": "EF.IMSI", "6f08": "EF.Keys", "6f09": "EF.KeysPS",
    "6f31": "EF.HPPLMN", "6f38": "EF.UST", "6f3c": "EF.SMS", "6f42": "EF.SMSP", "6f5b": "EF.START-HFN",
    "6f5c": "EF.THRESHOLD", "6f73": "EF.PSLOCI", "6f78": "EF.ACC", "6f7b": "EF.FPLMN", "6f7e": "EF.LOCI",
    "6fad": "EF.AD", "6fb7": "EF.ECC", "6fc4": "EF.NETPAR", "6fe3": "EF.EPSLOCI", "6fe4": "EF.EPSNSC",
    "4f01": "EF.5GS3GPPLOCI", "4f02": "EF.5GSN3GPPLOCI", "4f03": "EF.5GS3GPPNSC", "4f04": "EF.5GSN3GPPNSC",
    "4f05": "EF.5GAUTHKEYS", "4f06": "EF.UAC_AIC", "4f0a": "EF.Routing_Indicator",
}
ISIM_NAMES = {
    "6f02": "EF.IMPI", "6f03": "EF.DOMAIN", "6f04": "EF.IMPU", "6f06": "EF.ARR", "6f07": "EF.IST",
    "6f09": "EF.P-CSCF", "6fad": "EF.AD",
}
GSM_NAMES = {
    "6f05": "EF.LP", "6f07": "EF.IMSI", "6f20": "EF.Kc", "6f30": "EF.PLMNsel", "6f31": "EF.HPPLMN",
    "6f38": "EF.SST", "6f46": "EF.SPN", "6f52": "EF.KcGPRS", "6f53": "EF.LOCIGPRS", "6f74": "EF.BCCH",
    "6f78": "EF.ACC", "6f7b": "EF.FPLMN", "6f7e": "EF.LOCI", "6fad": "EF.AD", "6fae": "EF.Phase",
}
# made by the card itself: SFI tables and the DF name table
CARD_MADE = (SFI_TABLE, "a1df1d01")


def file_name(f):
    if getattr(f, "link", None):
        base = file_name_plain(f)
        return f"{base}, linked to /{'/'.join(['3f00'] + f.link)}".lstrip(", ")
    return file_name_plain(f)


def file_name_plain(f):
    if f.fid.startswith("a1") and len(f.fid) == 4 and f.fid not in NAMES:
        return f"SQN: SEQ_MS of IND {int(f.fid, 16) - 0xa100} (internal)"
    if "/7ff1/" in f.name:
        return ISIM_NAMES.get(f.fid, "")
    if "/7ff0/" in f.name:
        return USIM_NAMES.get(f.fid, "")
    if "/7f20/" in f.name:
        return GSM_NAMES.get(f.fid, "")
    return NAMES.get(f.fid, "")


def select_dir(parts):
    """SELECT of the DF with the FIDs parts (from the MF on), no data back"""
    if parts == ["3f00"]:
        return "> 00A4 000C 02 3F00\n< 9000"
    path = "".join(parts[1:]).upper()
    return f"> 00A4 080C {len(path) // 2:02X} {path}\n< 9000"


SECTIONS = [
    ("/3f00/7ff0/5fc0/", "DF.5GS in ADF.USIM (TS 31.102 4.4.11)"),
    ("/3f00/7ff0", "ADF.USIM (3GPP TS 31.102): the DF with its DF name, then its EFs"),
    ("/3f00/7ff1", "ADF.ISIM (3GPP TS 31.103)"),
    ("/3f00/7f20", "DF_GSM (3GPP TS 51.011 10.3): the SIM on the GSM interface (class 'A0')"),
    ("/3f00/a", "Files of the card itself (docs/configuration.md section 1): keys, PINs,\n"
     "# OTA, GlobalPlatform, SUSPEND, SUCI, SQN. A real card's COS has its own ways\n# for these."),
    ("/3f00/", "The MF and its EFs (ETSI TS 102 221 13)"),
]


def section_of(name):
    for prefix, title in SECTIONS:
        if name.startswith(prefix):
            return title
    return ""


def bcd(data):
    """digits of swapped BCD, F filler left out"""
    out = ""
    for b in data:
        for nib in (b & 0x0F, b >> 4):
            if nib != 0xF:
                out += "0123456789ABCDE"[nib]
    return out


def value_note(f, data):
    if f.fid == "2fe2":
        return f"ICCID {bcd(data)}"
    if f.fid == "6f07" and "/7ff0/" in f.name and data:
        digits = bcd(data[1:1 + data[0]])
        return f"IMSI {digits[1:]}"
    return ""


def perso_order(root):
    """files in the order of creation: in each DF its EFs (the card's own
    files last), then each DF with its content"""
    out = []

    def links_in(d):
        return any(p.suffix == ".def" and not p.with_suffix("").exists() for p in d.rglob("*.def"))

    def visit(d):
        kids = [p for p in sorted(d.iterdir()) if p.suffix != ".def"]
        # link EFs, which have their FCP only
        kids += [p.with_suffix("") for p in sorted(d.iterdir())
                 if p.suffix == ".def" and not p.with_suffix("").exists() and p.stem != "a100"]
        efs = [p for p in kids if not p.is_dir()]
        efs.sort(key=lambda p: (p.name.startswith("a"), p.name))
        for p in efs:
            out.append(File(p, root))
        # DFs with link EFs after the others, whose EFs they use
        for p in sorted((p for p in kids if p.is_dir()), key=lambda p: (links_in(p), p.name)):
            out.append(File(p, root))
            visit(p)

    visit(root / "3f00")
    return out


def cmd_perso(root, out, lock=True):
    """The APDUs that make a blank card (MF in the initialization state) into the
    tree: CREATE FILE with each FCP, the content with UPDATE BINARY / UPDATE
    RECORD ('FF' is there already), ACTIVATE FILE of the MF at the end (not
    with lock=False: the card stays in the initialization state)"""
    lines = ["# SPDX-License-Identifier: CC-BY-SA-4.0", "#",
             f"# Personalization of a blank card into the profile tree {root.name}/, made by",
             "# utils/tree.py perso. See profile/README.md.", ""]
    current = None
    shared = None
    section = None
    for f in perso_order(root):
        if f.fid in CARD_MADE:
            continue
        parts = f.name.strip("/").split("/")
        parent = parts[:-1]
        fcp = read_hex(f.path.parent / (f.fid + ".def")) if not f.shared_def else None
        if f.shared_def:
            # the FCP of a100 with this FID
            fcp = bytearray(shared)
            i = fcp.find(bytes.fromhex("8302a100"))
            fcp[i + 2:i + 4] = bytes.fromhex(f.fid)
            fcp = bytes(fcp)
        if f.fid == "a100":
            shared = fcp
        if section_of(f.name) != section:
            section = section_of(f.name)
            lines += ["", "# " + "=" * 74, f"# {section}", "# " + "=" * 74, ""]
        note = value_note(f, read_hex(f.content())) if not f.is_df else ""
        lines.append(f"# {f.name}  {file_name(f)}".rstrip() + (f": {note}" if note else ""))
        if parent != current:
            lines.append(select_dir(parent))
            current = parent
        lines.append(f"> 00E0 0000 {len(fcp):02X} {fcp.hex().upper()}")
        lines.append("< 9000")
        if f.is_df:
            current = parts
            continue
        if f.link:
            # no content of its own
            current = parent
            continue
        data = read_hex(f.path)
        d = f.descriptor()
        kind = d[0] & 0x07
        if kind in (2, 6):
            rec_len, nrec = d[1], d[2]
            recs = [data[i * rec_len:(i + 1) * rec_len] for i in range(nrec)]
            order = range(nrec - 1, -1, -1) if kind == 6 else range(nrec)
            for i in order:
                if kind == 2 and all(b == 0xFF for b in recs[i]):
                    continue
                p2 = "03" if kind == 6 else "04"
                p1 = "00" if kind == 6 else f"{i + 1:02X}"
                lines.append(f"> 00DC {p1}{p2} {rec_len:02X} {recs[i].hex().upper()}")
                lines.append("< 9000")
        else:
            for off in range(0, len(data), 0x80):
                chunk = data[off:off + 0x80]
                if all(b == 0xFF for b in chunk):
                    continue
                lines.append(f"> 00D6 {off:04X} {len(chunk):02X} {chunk.hex().upper()}")
                lines.append("< 9000")
        # the parent is still the current DF for the next file
        current = parent
    if lock:
        lines += ["# the end of the personalization: the MF becomes operational", select_dir(["3f00"]),
                  "> 0044 0000 02 3F00", "< 9000"]
    lines.append("")
    pathlib.Path(out).write_text("\n".join(lines))
    return 0


def main():
    here = pathlib.Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["list", "check", "c-array", "perso"])
    ap.add_argument("--tree", type=pathlib.Path, default=here.parent / "files")
    ap.add_argument("--mode", choices=["bin", "hex"], default="bin")
    ap.add_argument("--out", type=pathlib.Path)
    ap.add_argument("--no-lock", action="store_true", help="perso: no ACTIVATE FILE of the MF at the end")
    args = ap.parse_args()
    root = args.tree
    if args.command == "list":
        return cmd_list(root)
    if args.command == "check":
        return cmd_check(root)
    if not args.out:
        ap.error(f"{args.command} needs --out")
    if args.command == "perso":
        return cmd_perso(root, args.out, not args.no_lock)
    return cmd_c_array(root, args.mode, args.out)


if __name__ == "__main__":
    sys.exit(main())
