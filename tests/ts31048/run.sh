#!/bin/sh
# SPDX-License-Identifier: CC-BY-SA-4.0
#
# The test suite of 3GPP TS 31.048 (Annex E test area scripts) on the card of
# profile/examples/ts31048.apdu, against tests/ts31048/expected.txt.
#
#   tests/ts31048/run.sh <build dir> [<31048-xxx.zip or directory>]
#
# The scripts are ETSI's and not in this repository: specs/fetch.sh 31.048
# downloads the specification to specs/docs/3gpp/31048-510.zip, the default.
# Without it the test is skipped (exit 77). Each script runs on a fresh copy
# of the card, converted by utils/ts31048.py; the logs stay in ts31048.run.

set -u
B=$(cd "${1:?build dir}" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "$HERE/../.." && pwd)
ZIP=${2:-$SRC/specs/docs/3gpp/31048-510.zip}
[ -e "$ZIP" ] || { echo "no $ZIP (specs/fetch.sh 31.048): skipped"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "no python3: skipped"; exit 77; }

rm -rf ts31048.run && mkdir ts31048.run && cd ts31048.run || exit 1
sh "$SRC/profile/build.sh" "$B" card "$SRC/profile/perso.apdu" "$SRC/profile/examples/ts31048.apdu" \
	"$SRC/profile/lock.apdu" > build.log 2>&1 || { cat build.log; exit 1; }
python3 "$SRC/utils/ts31048.py" "$ZIP" scripts > convert.log || { cat convert.log; exit 1; }

bad=0
for s in scripts/*.apdu; do
	n=$(basename "$s" .apdu)
	rm -rf run && cp -R card run
	"$B/tests/card/uicc-test" --card sim:run --conf "$SRC/profile/examples/ts31048.conf" --modify "$s" \
		> "$n.log" 2>&1
	if grep -q "^ok 1" "$n.log"; then
		got=pass
	else
		got=$(grep -c "FAILED" "$n.log")
	fi
	want=$(awk -v n="$n" '$1 == n { print $2 }' "$HERE/expected.txt")
	[ -n "$want" ] || want=pass
	if [ "$got" = "$want" ]; then
		echo "ok   $n: $got"
	else
		echo "FAIL $n: $got, expected $want (ts31048.run/$n.log)"
		bad=1
	fi
done
exit $bad
