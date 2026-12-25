#!/bin/sh
# SPDX-License-Identifier: CC-BY-SA-4.0
#
# The way of a card factory (profile/README.md, "Master image and cards"):
# the master card in the initialization state, its image, the cards made
# from the image with their own values, the card tests on each of them.
#
#   clone_test.sh <source dir> <build dir> [--set key=value]...

set -eu
S=$(cd "$1" && pwd)
B=$(cd "$2" && pwd)
shift 2
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
IMG="python3 -I $S/utils/image.py"
fail() {
	echo "FAIL: $*"
	exit 1
}

# the master: perso.apdu without lock.apdu; with lock.apdu it is files/
sh "$S/profile/build.sh" "$B" "$T/master" "$S/profile/perso.apdu" >"$T/master.log" || fail "master card"
sh "$S/profile/build.sh" "$B" "$T/locked" "$S/profile/perso.apdu" "$S/profile/lock.apdu" >"$T/locked.log" || fail "locked card"
diff -r "$T/locked" "$S/files" >/dev/null || fail "perso.apdu + lock.apdu is not files/"

# the image: the same bytes each time, the same tree back
$IMG pack "$T/master" "$T/a.img" >/dev/null || fail "pack"
$IMG pack "$T/master" "$T/b.img" >/dev/null || fail "pack again"
cmp -s "$T/a.img" "$T/b.img" || fail "two images of one tree differ"
$IMG info "$T/a.img" | grep -q "state:  initialization" || fail "info: state"
$IMG unpack "$T/a.img" "$T/back" || fail "unpack"
diff -r "$T/master" "$T/back" >/dev/null || fail "unpack gave another tree"

# a changed image is refused
python3 -I - "$T/a.img" "$T/bad.img" <<'EOF'
import gzip, io, sys, tarfile
src = tarfile.open(sys.argv[1], "r:gz")
raw = io.BytesIO()
with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as t:
    for m in src.getmembers():
        data = src.extractfile(m).read()
        if m.name == "tree/3f00/a001":
            data = b"ff" + data[2:]
        m.size = len(data)
        t.addfile(m, io.BytesIO(data))
with gzip.open(sys.argv[2], "wb") as g:
    g.write(raw.getvalue())
EOF
if $IMG unpack "$T/bad.img" "$T/bad" 2>"$T/bad.err"; then fail "a changed image was unpacked"; fi
grep -q "SHA-256" "$T/bad.err" || fail "a changed image: $(cat "$T/bad.err")"
[ ! -e "$T/bad" ] || fail "a changed image left a tree"

# a used card is no master
cp -R "$T/master" "$T/used"
echo 0000000000000123 >"$T/used/3f00/a105"
if $IMG pack "$T/used" "$T/used.img" 2>/dev/null; then fail "an image of a used card"; fi

# the cards: an odd and an even IMSI length, new PINs and ADM on the second
cat >"$T/cards.csv" <<'EOF'
ICCID,IMSI,Ki,OPc,ADM,PIN1,PUK1
8999901000000000013,001010123456789,00112233445566778899aabbccddeeff,0123456789abcdef0123456789abcdef,,,
8999901000000000021,00101987654321,ffeeddccbbaa99887766554433221100,fedcba9876543210fedcba9876543210,87654321,4321,11223344
EOF
$IMG clone --build "$B" --image "$T/a.img" --cards "$T/cards.csv" --out "$T/cards" --check "$@" >"$T/clone.log" ||
	{ cat "$T/clone.log"; fail "clone"; }
cat "$T/clone.log"

c1=$T/cards/8999901000000000013/files/3f00
c2=$T/cards/8999901000000000021/files/3f00
[ "$(cat "$c1/2fe2")" = 989909010000000010f3 ] || fail "card 1: EF.ICCID $(cat "$c1/2fe2")"
[ "$(cat "$c1/7ff0/6f07")" = 080910101032547698 ] || fail "card 1: EF.IMSI $(cat "$c1/7ff0/6f07")"
[ "$(cat "$c2/7ff0/6f07")" = 0801101089674523f1 ] || fail "card 2: EF.IMSI $(cat "$c2/7ff0/6f07")"
# DF_GSM's EF.IMSI is linked to the USIM's: no content of its own
[ ! -e "$c2/7f20/6f07" ] && [ -e "$c2/7f20/6f07.def" ] || fail "card 2: EF.IMSI of DF_GSM not linked"
grep -q "^ffeeddccbbaa99887766554433221100fedcba9876543210fedcba9876543210" "$c2/a001" || fail "card 2: K, OPc"
grep -q "0a3837363534333231" "$c2/a003" || fail "card 2: ADM"
# the MF of each card is operational now
grep -q "8a0105" "$c1.def" || fail "card 1 not activated"
# only these files differ from the locked master
want="2fe2 6f02 6f04 6f07 a001 a003"
got=$(diff -rq "$T/locked" "$T/cards/8999901000000000021/files" | awk '{print $2}' | xargs -n1 basename | sort | xargs)
[ "$got" = "$want" ] || fail "card 2 changed: $got"
got=$(diff -rq "$T/locked" "$T/cards/8999901000000000013/files" | awk '{print $2}' | xargs -n1 basename | sort | xargs)
[ "$got" = "2fe2 6f02 6f04 6f07 a001" ] || fail "card 1 changed: $got"

# a wrong check digit in an ICCID is refused, the other cards are still made
cat >"$T/bad.csv" <<'EOF'
iccid,imsi,k,opc
8999901000000000014,001010000000002,00112233445566778899aabbccddeeff,0123456789abcdef0123456789abcdef
8999901000000000039,001010000000003,00112233445566778899aabbccddeeff,0123456789abcdef0123456789abcdef
EOF
if $IMG clone --build "$B" --image "$T/a.img" --cards "$T/bad.csv" --out "$T/bad_cards" >"$T/bad_clone.log"; then
	fail "a wrong ICCID was taken"
fi
grep -q "^not ok 1 .*Luhn" "$T/bad_clone.log" || fail "wrong ICCID: $(cat "$T/bad_clone.log")"
grep -q "^ok 2 8999901000000000039" "$T/bad_clone.log" || fail "the good card after a bad one"
echo "all ok"
