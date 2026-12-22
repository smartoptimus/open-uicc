# SPDX-License-Identifier: CC-BY-SA-4.0
"""Seed corpus for the fuzz targets, made from the APDU scripts.

apdu/:    every command of tests/scripts/*.apdu ('>', '>>' and '>app'
          lines) alone, and each script as one session (commands as a
          length byte and the bytes, the format of fuzz_apdu.c), plus the
          length edges of the parser;
profile/: personalization strings in the format of
          docs/configuration.md section 2.
"""

import argparse
import hashlib
import pathlib
import re

HEX = re.compile(r"[0-9a-fA-F]")


def script_commands(path):
    """The commands of a script; lines whose hex needs the description
    ($name) or that are not commands are left out."""
    cmds = []
    for line in path.read_text().splitlines():
        line = line.strip()
        m = re.match(r"^(>>|>app|>)\s+(.*)$", line)
        if not m or "$" in m.group(2):
            continue
        digits = "".join(c for c in m.group(2) if HEX.match(c))
        if len(digits) % 2 == 0 and len(digits) >= 8:
            cmds.append(bytes.fromhex(digits))
    return cmds


def apdu_seeds(scripts):
    seeds = []
    for path in scripts:
        cmds = script_commands(path)
        seeds += cmds
        session = [c for c in cmds if 4 <= len(c) <= 255][:24]
        if session:
            seeds.append(b"".join(bytes([len(c)]) + c for c in session))
    # the length edges: short Lc that claims more than there is, extended
    # Lc of 255, 256 and 257 (past apdu->cmd)
    seeds += [bytes([0x80, 0xF2, 0x00, 0x00, lc]) + b"\x00" * (lc // 2) for lc in (1, 2, 7, 255)]
    seeds += [b"\x00\xD6\x00\x00\x00" + lc.to_bytes(2, "big") + b"\x5a" * lc for lc in (255, 256, 257)]
    seeds.append(b"")
    return seeds


def profile_seeds():
    def obj(tag, value):
        # tag and length as hex characters; the length counts characters
        return f"{tag:02X}{len(value):02X}{value}"

    k = "F0E1D2C3B4A5968778695A4B3C2D1E0F"
    full = (obj(0x01, "080910101032540636") + obj(0x02, "98001032547698103214") + obj(0x03, k) +
            obj(0x04, k) + obj(0x05, k) + obj(0x06, k) + obj(0x08, "31323334FFFFFFFF") +
            obj(0x0A, "3837363534333231") + obj(0x0B, "3132333435363738"))
    return [s.encode() for s in (full, full + "FF00", obj(0x01, "080910101032540636"), obj(0x02, "1234"), "")]


def write(out, seeds):
    out.mkdir(parents=True, exist_ok=True)
    for seed in seeds:
        (out / hashlib.sha1(seed).hexdigest()).write_bytes(seed)
    return len(set(seeds))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scripts", required=True, type=pathlib.Path, help="directory of .apdu scripts")
    ap.add_argument("--out", required=True, type=pathlib.Path)
    args = ap.parse_args()
    n_apdu = write(args.out / "apdu", apdu_seeds(sorted(args.scripts.glob("*.apdu"))))
    n_profile = write(args.out / "profile", profile_seeds())
    print(f"fuzz corpus: {n_apdu} apdu seeds, {n_profile} profile seeds in {args.out}")


if __name__ == "__main__":
    main()
