#!/bin/sh
# SPDX-License-Identifier: CC-BY-SA-4.0
#
# The test suite of 3GPP TS 31.048 (Annex E test area scripts) on the card of
# profile/examples/ts31048.apdu, against tests/ts31048/expected.txt (the
# number of scripts, the result of each) and tests/ts31048/steps.txt (each
# check that fails, by script line and status word): the same number of
# failed checks of other steps is a failure too.
#
#   tests/ts31048/run.sh <build dir> [<31048-xxx.zip or directory>]
#
# The scripts are ETSI's and not in this repository: sh specs/fetch.sh 31.048
# downloads the specification (V5.1.0) to specs/docs/3gpp/31048-510.zip, the
# default; the expectations are those of that version.
# Without it the test is skipped (exit 77). Each script runs on a fresh copy
# of the card, converted by utils/ts31048.py; the logs stay in ts31048.run.

set -u
B=$(cd "${1:?build dir}" && pwd)
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "$HERE/../.." && pwd)
ZIP=${2:-$SRC/specs/docs/3gpp/31048-510.zip}
[ -e "$ZIP" ] || { echo "no $ZIP (sh specs/fetch.sh 31.048): skipped"; exit 77; }
command -v python3 >/dev/null 2>&1 || { echo "no python3: skipped"; exit 77; }

rm -rf ts31048.run && mkdir ts31048.run && cd ts31048.run || exit 1
sh "$SRC/profile/build.sh" "$B" card "$SRC/profile/perso.apdu" "$SRC/profile/examples/ts31048.apdu" \
	"$SRC/profile/lock.apdu" > build.log 2>&1 || { cat build.log; exit 1; }
python3 "$SRC/utils/ts31048.py" "$ZIP" scripts > convert.log || { cat convert.log; exit 1; }

bad=0
want_n=$(awk '$1 == "scripts:" { print $2 }' "$HERE/expected.txt")
got_n=$(ls scripts/*.apdu | wc -l)
if [ "$got_n" -ne "$want_n" ]; then
	echo "FAIL $got_n scripts, expected $want_n"
	bad=1
fi
# every script that expected.txt or steps.txt names is there
for n in $(awk '$1 !~ /^#/ && $1 != "scripts:" && NF { print $1 }' "$HERE/expected.txt") \
	$(grep -v '^#' "$HERE/steps.txt" | sed 's/\.apdu:.*//' | sort -u); do
	[ -e "scripts/$n.apdu" ] || { echo "FAIL no script $n"; bad=1; }
done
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
	# the checks that failed, as steps.txt has them
	grep "FAILED" "$n.log" | sed 's/^#   FAILED scripts\///; s/: other data than expected:.*/: other data than expected/' \
		> "$n.steps"
	grep "^$n\.apdu:" "$HERE/steps.txt" > "$n.want" || true
	if [ "$got" != "$want" ]; then
		echo "FAIL $n: $got, expected $want (ts31048.run/$n.log)"
		bad=1
	elif ! cmp -s "$n.steps" "$n.want"; then
		echo "FAIL $n: other failed checks than steps.txt (ts31048.run/$n.log)"
		diff "$n.want" "$n.steps"
		bad=1
	else
		echo "ok   $n: $got"
	fi
done
exit $bad
