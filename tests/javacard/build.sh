#!/bin/sh
# SPDX-License-Identifier: CC-BY-SA-4.0
#
# Build the test applets into CAP files and tests/jcvm/caps.h. Needs a JDK
# and the Java Card Development Kit Tools (converter), which are not part of
# this repository:
#
#   JC_TOOLS=/path/to/java_card_devkit_tools UICC_API=/path/to/ts_102241 \
#       GP_API=/path/to/gpapi USIM_API=/path/to/ts_31130 SIM_API=/path/to/ts_43019 \
#       sh tests/javacard/build.sh OUT
#
# UICC_API is the content of the archive of ETSI TS 102 241 (its Annex A
# jar uicc-api-for-java-card-REL-17_5.jar, and the export files of Annex B
# unpacked into UICC_API/exp), for the applets of the uicc API. GP_API is the
# GlobalPlatform Card API org.globalplatform 1.8 (gpapi-globalplatform.jar
# and exports23/), for the gp applets. USIM_API is the content of the
# archives of 3GPP TS 31.130: the sources of its Annex A in USIM_API/src
# (built here into classes) and the export files of Annex B in
# USIM_API/exp, for the usat applet. SIM_API is the content of the archive
# of 3GPP TS 43.019: the sources of its Annex A in SIM_API/Annex_A_java
# (built here into classes) and the export files of Annex B in
# SIM_API/Annex_B_Export_Files, for the sim applet.
#
# The packages and their AIDs are listed below; caps.h holds their load
# file data blocks (cap2c.py).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${1:?output directory}
: "${JC_TOOLS:?set JC_TOOLS to the Java Card Development Kit Tools}"
: "${UICC_API:?set UICC_API to the files of ETSI TS 102 241}"
: "${GP_API:?set GP_API to the GlobalPlatform Card API org.globalplatform 1.8}"
: "${USIM_API:?set USIM_API to the files of 3GPP TS 31.130}"
: "${SIM_API:?set SIM_API to the files of 3GPP TS 43.019}"
API=$JC_TOOLS/lib/api_classic-3.0.5.jar
EXP=$OUT/exp
mkdir -p "$OUT/classes" "$OUT/classes32" "$EXP"
# the export files of the API come with the tools
(cd "$EXP" && unzip -oq "$JC_TOOLS/lib/tools.jar" 'api_export_files_3.0.5/*' 'api_export_files_3.2.0/*')
EXPORTS=$EXP/api_export_files_3.0.5

# the crypto applet uses the API of 3.2 (one-shot objects, AEADCipher,
# NamedParameterSpec), the others that of 3.0.5
javac -g -source 8 -target 8 -nowarn -cp "$API" -d "$OUT/classes" \
	$(find "$HERE/src" -name '*.java' ! -path '*/crypto/*' ! -path '*/uicc/*' ! -path '*/toolkit/*' ! -path '*/gp/*' ! -path '*/usat/*' \
		! -path '*/sim/*' ! -path '*/x/*' ! -path '*/xt/*') 2>&1 |
	grep -v '^warning\|^Note\|^Picked up\|^[0-9]* warning' || true
javac -g -source 8 -target 8 -nowarn -cp "$JC_TOOLS/lib/api_classic-3.2.0.jar" -d "$OUT/classes32" \
	$(find "$HERE/src" -name '*.java' \( -path '*/crypto/*' -o -path '*/x/*' -o -path '*/xt/*' \)) 2>&1 |
	grep -v '^warning\|^Note\|^Picked up\|^[0-9]* warning' || true
# the uicc and toolkit applets: the API of 3.2 and the uicc API of TS 102 241
javac -g -source 8 -target 8 -nowarn -cp "$JC_TOOLS/lib/api_classic-3.2.0.jar:$UICC_API/uicc-api-for-java-card-REL-17_5.jar" \
	-d "$OUT/classes32" $(find "$HERE/src" -name '*.java' \( -path '*/uicc/*' -o -path '*/toolkit/*' \)) 2>&1 |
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
convert org.openuicc.jctest.rmi 0xF0:0x55:0x49:0x43:0x43:0xC0 1.0 -i \
	-applet 0xF0:0x55:0x49:0x43:0x43:0xC0:0x01 org.openuicc.jctest.rmi.Rmi
convert org.openuicc.jctest.ext 0xF0:0x55:0x49:0x43:0x43:0xB0 1.0 \
	-applet 0xF0:0x55:0x49:0x43:0x43:0xB0:0x01 org.openuicc.jctest.ext.Ext \
	-applet 0xF0:0x55:0x49:0x43:0x43:0xB0:0x02 org.openuicc.jctest.ext.Plain
sh "$JC_TOOLS/bin/converter.sh" -nobanner -classdir "$OUT/classes32" -exportpath "$EXP/api_export_files_3.2.0" \
	-out CAP EXP -d "$OUT/cap" -target 3.2.0 -applet 0xF0:0x55:0x49:0x43:0x43:0x50:0x01 \
	org.openuicc.jctest.crypto.Crypto org.openuicc.jctest.crypto 0xF0:0x55:0x49:0x43:0x43:0x50 1.0 2>&1 |
	grep -v '^Picked up' || true
# the optional packages (javacardx.framework.*, javacardx.security.util)
sh "$JC_TOOLS/bin/converter.sh" -nobanner -i -classdir "$OUT/classes32" -exportpath "$EXP/api_export_files_3.2.0" \
	-out CAP EXP -d "$OUT/cap" -target 3.2.0 -applet 0xF0:0x55:0x49:0x43:0x43:0xD0:0x01 org.openuicc.jctest.x.X \
	org.openuicc.jctest.x 0xF0:0x55:0x49:0x43:0x43:0xD0 1.0 2>&1 | grep -v '^Picked up' || true
sh "$JC_TOOLS/bin/converter.sh" -nobanner -classdir "$OUT/classes32" -exportpath "$EXP/api_export_files_3.2.0" \
	-out CAP EXP -d "$OUT/cap" -target 3.2.0 -applet 0xF0:0x55:0x49:0x43:0x43:0xE0:0x01 org.openuicc.jctest.xt.XT \
	org.openuicc.jctest.xt 0xF0:0x55:0x49:0x43:0x43:0xE0 1.0 2>&1 | grep -v '^Picked up' || true
sh "$JC_TOOLS/bin/converter.sh" -nobanner -i -classdir "$OUT/classes32" \
	-exportpath "$EXP/api_export_files_3.2.0:$UICC_API/exp" -out CAP EXP -d "$OUT/cap" -target 3.2.0 \
	-applet 0xF0:0x55:0x49:0x43:0x43:0x60:0x01 org.openuicc.jctest.uicc.Uicc org.openuicc.jctest.uicc \
	0xF0:0x55:0x49:0x43:0x43:0x60 1.0 2>&1 | grep -v '^Picked up' || true
sh "$JC_TOOLS/bin/converter.sh" -nobanner -i -classdir "$OUT/classes32" \
	-exportpath "$EXP/api_export_files_3.2.0:$UICC_API/exp" -out CAP EXP -d "$OUT/cap" -target 3.2.0 \
	-applet 0xF0:0x55:0x49:0x43:0x43:0x70:0x01 org.openuicc.jctest.toolkit.Toolkit org.openuicc.jctest.toolkit \
	0xF0:0x55:0x49:0x43:0x43:0x70 1.0 2>&1 | grep -v '^Picked up' || true

# the gp applets: the API of 3.2 and the GlobalPlatform Card API 1.8
javac -g -source 8 -target 8 -nowarn \
	-cp "$JC_TOOLS/lib/api_classic-3.2.0.jar:$GP_API/gpapi-globalplatform.jar:$UICC_API/uicc-api-for-java-card-REL-17_5.jar" \
	-d "$OUT/classes32" $(find "$HERE/src" -name '*.java' -path '*/gp/*') 2>&1 |
	grep -v '^warning\|^Note\|^Picked up\|^[0-9]* warning' || true
sh "$JC_TOOLS/bin/converter.sh" -nobanner -classdir "$OUT/classes32" \
	-exportpath "$EXP/api_export_files_3.2.0:$GP_API/exports23:$UICC_API/exp" -out CAP EXP -d "$OUT/cap" -target 3.2.0 \
	-applet 0xF0:0x55:0x49:0x43:0x43:0x80:0x01 org.openuicc.jctest.gp.Gp \
	-applet 0xF0:0x55:0x49:0x43:0x43:0x80:0x02 org.openuicc.jctest.gp.GpApp org.openuicc.jctest.gp \
	0xF0:0x55:0x49:0x43:0x43:0x80 1.0 2>&1 | grep -v '^Picked up' || true

# the usat applet: the API of 3.2, the uicc API and the uicc.usim API of
# TS 31.130 (its classes from the sources of Annex A)
mkdir -p "$OUT/usimapi"
javac -g -source 8 -target 8 -nowarn -cp "$JC_TOOLS/lib/api_classic-3.2.0.jar:$UICC_API/uicc-api-for-java-card-REL-17_5.jar" \
	-d "$OUT/usimapi" $(find "$USIM_API/src/" -name '*.java') 2>&1 |
	grep -v '^warning\|^Note\|^Picked up\|^[0-9]* warning' || true
javac -g -source 8 -target 8 -nowarn \
	-cp "$JC_TOOLS/lib/api_classic-3.2.0.jar:$UICC_API/uicc-api-for-java-card-REL-17_5.jar:$OUT/usimapi" \
	-d "$OUT/classes32" $(find "$HERE/src" -name '*.java' -path '*/usat/*') 2>&1 |
	grep -v '^warning\|^Note\|^Picked up\|^[0-9]* warning' || true
sh "$JC_TOOLS/bin/converter.sh" -nobanner -i -classdir "$OUT/classes32" \
	-exportpath "$EXP/api_export_files_3.2.0:$UICC_API/exp:$USIM_API/exp" -out CAP EXP -d "$OUT/cap" -target 3.2.0 \
	-applet 0xF0:0x55:0x49:0x43:0x43:0x90:0x01 org.openuicc.jctest.usat.Usat org.openuicc.jctest.usat \
	0xF0:0x55:0x49:0x43:0x43:0x90 1.0 2>&1 | grep -v '^Picked up' || true

# the sim applet: the API of 3.0.5 and the SIM API of TS 43.019 (its classes
# from the sources of Annex A)
mkdir -p "$OUT/simapi" "$OUT/classes_sim"
javac -g -source 8 -target 8 -nowarn -cp "$API" -d "$OUT/simapi" $(find "$SIM_API/Annex_A_java" -name '*.java') 2>&1 |
	grep -v '^warning\|^Note\|^Picked up\|^[0-9]* warning' || true
javac -g -source 8 -target 8 -nowarn -cp "$API:$OUT/simapi" -d "$OUT/classes_sim" \
	$(find "$HERE/src" -name '*.java' -path '*/sim/*') 2>&1 |
	grep -v '^warning\|^Note\|^Picked up\|^[0-9]* warning' || true
sh "$JC_TOOLS/bin/converter.sh" -nobanner -classdir "$OUT/classes_sim" \
	-exportpath "$EXPORTS:$SIM_API/Annex_B_Export_Files" -out CAP EXP -d "$OUT/cap" -target 3.0.5 \
	-applet 0xF0:0x55:0x49:0x43:0x43:0xA0:0x01 org.openuicc.jctest.sim.Sim org.openuicc.jctest.sim \
	0xF0:0x55:0x49:0x43:0x43:0xA0 1.0 2>&1 | grep -v '^Picked up' || true

cap() {
	find "$OUT/cap" -path "*/$1/javacard/*.cap" | head -1
}

python3 -I "$HERE/../jcvm/cap2c.py" \
	cap_basic="$(cap jctest/basic)" cap_lib="$(cap jctest/lib)" cap_server="$(cap jctest/server)" \
	cap_client="$(cap jctest/client)" cap_ints="$(cap jctest/ints)" cap_crypto="$(cap jctest/crypto)" \
	cap_uicc="$(cap jctest/uicc)" cap_toolkit="$(cap jctest/toolkit)" cap_gp="$(cap jctest/gp)" \
	cap_usat="$(cap jctest/usat)" cap_sim="$(cap jctest/sim)" cap_ext="$(cap jctest/ext)" \
	cap_rmi="$(cap jctest/rmi)" cap_x="$(cap jctest/x)" cap_xt="$(cap jctest/xt)" \
	> "$HERE/../jcvm/caps.h"
clang-format -i "$HERE/../jcvm/caps.h"
