#!/bin/sh
# SPDX-License-Identifier: CC-BY-SA-4.0
#
# Build a card: the blank card (profile/blank, what the COS brings along),
# then personalization scripts on top, one after the other.
#
#   profile/build.sh [--pcsc] <build dir> <out dir> [script.apdu ...]
#
# Without scripts: profile/perso.apdu and profile/lock.apdu, which give files/;
# perso.apdu alone gives the master card for an image (utils/image.py). The card is the
# library in the process (sim:), or with --pcsc the softsim program in the
# virtual reader of vsmartcard, reached over pcscd like a physical card
# (needs pcscd and vsmartcard-vpcd; exit 77 without them). <out dir> gets
# the profile tree; it must not exist yet.

set -eu
pcsc=
if [ "${1:-}" = "--pcsc" ]; then
	pcsc=1
	shift
fi
B=$(cd "${1:?build dir}" && pwd)
OUT=${2:?out dir}
shift 2
HERE=$(cd "$(dirname "$0")" && pwd)
[ $# -gt 0 ] || set -- "$HERE/perso.apdu" "$HERE/lock.apdu"
[ ! -e "$OUT" ] || { echo "$OUT exists"; exit 2; }
CONF="$HERE/../tests/card/profiles/softsim.conf"

if [ -n "$pcsc" ]; then
	command -v pcscd >/dev/null 2>&1 || { echo "no pcscd"; exit 77; }
	found=
	for d in /usr/lib/pcsc/drivers /usr/lib/*/pcsc/drivers /usr/local/lib/pcsc/drivers; do
		ls "$d"/serial/libifdvpcd.so* >/dev/null 2>&1 && found=1
	done
	[ -n "$found" ] || { echo "no vpcd driver"; exit 77; }
fi
cp -R "$HERE/blank" "$OUT"
OUT=$(cd "$OUT" && pwd)

if [ -z "$pcsc" ]; then
	"$B/tests/card/uicc-test" --card "sim:$OUT" --conf "$CONF" --modify "$@"
	exit $?
fi

started=
if ! pgrep -x pcscd >/dev/null; then
	pcscd -f --disable-polkit >/dev/null 2>&1 &
	started=$!
	sleep 1
fi
# softsim runs in the directory that holds files/
W=$(mktemp -d)
ln -s "$OUT" "$W/files"
(cd "$W" && exec "$B/src/softsim/softsim" >/dev/null 2>&1) &
sim=$!
rc=2
i=0
while [ $i -lt 20 ]; do
	set +e
	"$B/tests/card/uicc-test" --card "pcsc:Virtual PCD 00 00" --conf "$CONF" --modify "$@"
	rc=$?
	set -e
	[ $rc -ne 2 ] && break
	sleep 0.5
	i=$((i + 1))
done
kill $sim 2>/dev/null || true
wait $sim 2>/dev/null || true
# the next one may start its own pcscd: this one has to be gone
[ -z "$started" ] || { kill "$started" 2>/dev/null && wait "$started" 2>/dev/null; } || true
rm -rf "$W"
exit $rc
