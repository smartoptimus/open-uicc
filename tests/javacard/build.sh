#!/bin/sh
# SPDX-License-Identifier: CC-BY-SA-4.0
#
# Build the test applets into CAP files and tests/jcvm/caps.h. Needs a JDK
# and the Java Card Development Kit Tools (converter), which are not part of
# this repository:
#
#   JC_TOOLS=/path/to/java_card_devkit_tools sh tests/javacard/build.sh OUT
#
# The packages and their AIDs are listed below; caps.h holds their load
# file data blocks (cap2c.py).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:?output directory}
: "${JC_TOOLS:?set JC_TOOLS to the Java Card Development Kit Tools}"
API=$JC_TOOLS/lib/api_classic-3.0.5.jar
EXP=$OUT/exp
mkdir -p "$OUT/classes" "$EXP"
# the export files of the API come with the tools
(cd "$EXP" && unzip -oq "$JC_TOOLS/lib/tools.jar" 'api_export_files_3.0.5/*')
EXPORTS=$EXP/api_export_files_3.0.5

javac -g -source 8 -target 8 -nowarn -cp "$API" -d "$OUT/classes" $(find "$HERE/src" -name '*.java') 2>&1 |
	grep -v '^warning\|^Note\|^Picked up\|^[0-9]* warning' || true

# convert <package> <package AID> <version> [-applet AID class]... [-i]
convert() {
	pkg=$1
	aid=$2
	ver=$3
	shift 3
	sh "$JC_TOOLS/bin/converter.sh" -nobanner -classdir "$OUT/classes" -exportpath "$EXPORTS:$OUT/cap" \
		-out CAP EXP -d "$OUT/cap" -target 3.0.5 "$@" "$pkg" "$aid" "$ver" 2>&1 | grep -v '^Picked up' || true
}

convert org.openuicc.jctest.basic 0xF0:0x55:0x49:0x43:0x43:0x10 1.0 \
	-applet 0xF0:0x55:0x49:0x43:0x43:0x10:0x01 org.openuicc.jctest.basic.Basic
convert org.openuicc.jctest.lib 0xF0:0x55:0x49:0x43:0x43:0x20 1.0
convert org.openuicc.jctest.server 0xF0:0x55:0x49:0x43:0x43:0x21 1.0 \
	-applet 0xF0:0x55:0x49:0x43:0x43:0x21:0x00:0x01 org.openuicc.jctest.server.Server
convert org.openuicc.jctest.client 0xF0:0x55:0x49:0x43:0x43:0x22 1.0 \
	-applet 0xF0:0x55:0x49:0x43:0x43:0x22:0x00:0x01 org.openuicc.jctest.client.Client
convert org.openuicc.jctest.ints 0xF0:0x55:0x49:0x43:0x43:0x30 1.0 -i \
	-applet 0xF0:0x55:0x49:0x43:0x43:0x30:0x01 org.openuicc.jctest.ints.Ints

cap() {
	find "$OUT/cap" -path "*/$1/javacard/*.cap" | head -1
}

python3 -I "$HERE/../jcvm/cap2c.py" \
	cap_basic="$(cap jctest/basic)" cap_lib="$(cap jctest/lib)" cap_server="$(cap jctest/server)" \
	cap_client="$(cap jctest/client)" cap_ints="$(cap jctest/ints)" > "$HERE/../jcvm/caps.h"
