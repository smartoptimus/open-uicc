#!/bin/sh
# SPDX-License-Identifier: CC-BY-SA-4.0
#
# The card tests over PC/SC, with the softsim of a build as the card: pcscd
# with the vpcd driver of vsmartcard gives a reader "Virtual PCD 00 00",
# softsim connects to it (port 35963) with a copy of files/. The same path
# as a physical card in a reader, apart from the reader.
#
#   run-pcsc.sh <build dir> [uicc-test options and tests]
#
# Needs pcscd and vsmartcard-vpcd; started here when pcscd is not running.
# Exit 77 when they are missing.

set -u
B=$(cd "${1:?build dir}" && pwd)
shift
SRC=$(cd "$(dirname "$0")/../.." && pwd)
command -v pcscd >/dev/null 2>&1 || { echo "no pcscd"; exit 77; }
found=
for d in /usr/lib/pcsc/drivers /usr/lib/*/pcsc/drivers /usr/local/lib/pcsc/drivers; do
	ls "$d"/serial/libifdvpcd.so* >/dev/null 2>&1 && found=1
done
[ -n "$found" ] || { echo "no vpcd driver"; exit 77; }

W=$(mktemp -d)
started=
if ! pgrep -x pcscd >/dev/null; then
	# polkit would refuse clients in a container
	pcscd -f --disable-polkit >"$W/pcscd.log" 2>&1 &
	started=$!
	sleep 1
fi
cp -R "$SRC/files" "$W/"
(cd "$W" && exec "$B/src/softsim/softsim" >"$W/softsim.log" 2>&1) &
sim=$!

rc=2
i=0
while [ $i -lt 20 ]; do
	"$B/tests/card/uicc-test" --card "pcsc:Virtual PCD 00 00" --conf "$SRC/tests/card/profiles/softsim.conf" "$@"
	rc=$?
	[ $rc -ne 2 ] && break
	# the reader or the card is not there yet
	sleep 0.5
	i=$((i + 1))
done

kill $sim 2>/dev/null
wait $sim 2>/dev/null
# the next test may start its own pcscd: this one has to be gone
[ -n "$started" ] && kill "$started" 2>/dev/null && wait "$started" 2>/dev/null
rm -rf "$W"
exit $rc
