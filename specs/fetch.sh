#!/bin/sh
# SPDX-License-Identifier: CC-BY-SA-4.0
#
# Download the freely available specifications open-uicc is written from
# (ETSI, 3GPP, 3GPP2 through ARIB, BSI, ITU-T) into specs/docs/ (ignored by git). The documents keep their publishers'
# copyright and terms of use; they are not part of open-uicc.
#
# Usage: sh specs/fetch.sh [pattern...]
#   Without patterns everything is downloaded. A pattern selects the entries
#   whose group or name contains it, e.g. "etsi", "3gpp2", "31.102".
#   The RFCs, the NIST publications, SEC 1 and SEC 2 are in specs/rfc,
#   specs/nist and specs/secg.
#   Files already present are kept.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
out="$here/docs"
etsi=https://www.etsi.org/deliver/etsi_ts
tgpp=https://www.3gpp.org/ftp/Specs/archive
arib=https://www.arib.or.jp/english/html/overview/doc/STD-T64v6_90/Specification
tgpp2=https://www.3gpp2.org/Public_html/Specs
bsi=https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03110
bsi111=https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03111
itu=https://www.itu.int/rec

# group name location
#   url:<url>              fixed address; <url>#<file> saves it as <file>
#   3gpp:<release letter>  the newest version of that release in the 3GPP
#                          archive (h = Release 17, j = Release 19)
# The groups etsi19 and 3gpp19 hold the editions of the next step (see
# docs/roadmap.md); etsi and 3gpp those the code follows now.
list() {
	cat <<EOF
etsi 101220 url:$etsi/101200_101299/101220/18.03.00_60/ts_101220v180300p.pdf
etsi 102221 url:$etsi/102200_102299/102221/17.04.00_60/ts_102221v170400p.pdf
etsi 102222 url:$etsi/102200_102299/102222/17.00.00_60/ts_102222v170000p.pdf
etsi 102223 url:$etsi/102200_102299/102223/17.02.00_60/ts_102223v170200p.pdf
etsi 102225 url:$etsi/102200_102299/102225/17.00.00_60/ts_102225v170000p.pdf
etsi 102226 url:$etsi/102200_102299/102226/17.02.00_60/ts_102226v170200p.pdf
etsi 102241 url:$etsi/102200_102299/102241/17.05.01_60/ts_102241v170501p.pdf
etsi 102310 url:$etsi/102300_102399/102310/09.01.00_60/ts_102310v090100p.pdf
etsi 102230-2 url:$etsi/102200_102299/10223002/17.05.00_60/ts_10223002v170500p.pdf
etsi 102127 url:$etsi/102100_102199/102127/15.00.00_60/ts_102127v150000p.pdf
etsi 102268 url:$etsi/102200_102299/102268/07.03.00_60/ts_102268v070300p.pdf
etsi 102484 url:$etsi/102400_102499/102484/11.02.00_60/ts_102484v110200p.pdf
3gpp 31.101 3gpp:h
3gpp 31.102 3gpp:h
3gpp 31.103 3gpp:h
3gpp 31.111 3gpp:h
3gpp 31.115 3gpp:h
3gpp 31.116 3gpp:h
3gpp 31.130 3gpp:h
3gpp 31.133 3gpp:h
3gpp 31.213 3gpp:h
3gpp 23.003 3gpp:h
3gpp 23.032 3gpp:h
3gpp 23.038 3gpp:h
3gpp 23.040 3gpp:h
3gpp 23.041 3gpp:h
3gpp 24.008 3gpp:h
3gpp 24.229 3gpp:h
3gpp 24.501 3gpp:h
3gpp 33.102 3gpp:h
3gpp 33.220 3gpp:h
3gpp 33.402 3gpp:h
3gpp 33.501 3gpp:h
3gpp 33.110 url:$etsi/133100_133199/133110/19.00.00_60/ts_133110v190000p.pdf
3gpp 33.246 url:$etsi/133200_133299/133246/19.00.00_60/ts_133246v190000p.pdf
3gpp 34.108 3gpp:f
3gpp 35.206 3gpp:h
3gpp 35.207 3gpp:h
3gpp 35.208 3gpp:h
3gpp 35.231 3gpp:h
3gpp 35.232 3gpp:h
3gpp 55.205 3gpp:h
3gpp 31.122 3gpp:h
3gpp 51.017 3gpp:4
3gpp 31.048 url:$tgpp/31_series/31.048/31048-510.zip
3gpp 23.048 3gpp:5
3gpp 51.013 3gpp:h
3gpp 31.124 3gpp:h
3gpp 43.020 3gpp:h
3gpp 43.019 3gpp:6
3gpp 51.011 3gpp:4
3gpp 51.014 3gpp:4
3gpp2 C.S0065-C url:$arib/ARIB_STD-T64-C.S0065-Cv1.0.pdf
3gpp2 C.S0023-D url:$arib/ARIB_STD-T64-C.S0023-Dv3.0.pdf
3gpp2 C.S0016-D url:$arib/ARIB_STD-T64-C.S0016-Dv2.0.pdf
3gpp2 C.S0074-B url:$arib/ARIB_STD-T64-C.S0074-Bv1.0.pdf
3gpp2 S.S0053-0 url:$arib/ARIB_STD-T64-S.S0053-0v2.0.pdf
3gpp2 S.S0054-0 url:$arib/ARIB_STD-T64-S.S0054-0v1.0.pdf
3gpp2 C.S0004-E url:$arib/ARIB_STD-T64-C.S0004-Ev3.0.pdf
3gpp2 C.S0005-E url:$arib/ARIB_STD-T64-C.S0005-Ev3.0.pdf
3gpp2 C.R1001-I url:$arib/ARIB_STD-T64-C.R1001-Iv2.0.pdf
3gpp2 S.S0055-A url:$arib/ARIB_STD-T64-S.S0055-Av4.0.pdf
3gpp2 S.S0078-A url:$tgpp2/S.S0078-A_v4.0_080118.pdf
3gpp2 S.S0078-B url:$arib/ARIB_STD-T64-S.S0078-Bv1.0.pdf
3gpp2 S.S0083-A url:$tgpp2/S.S0083-A_v1.0_040826.pdf
3gpp2 S.S0086-B url:$tgpp2/S.S0086-B_v2.0_080222.pdf
3gpp2 S.S0110-0 url:$tgpp2/S.S0110-0_v1.0_060224.pdf
3gpp2 X.S0022-A url:$tgpp2/X.S0022-A_v1.0_070424.pdf
etsi19 102221 url:$etsi/102200_102299/102221/18.04.00_60/ts_102221v180400p.pdf
etsi19 102222 url:$etsi/102200_102299/102222/17.01.00_60/ts_102222v170100p.pdf
etsi19 102223 url:$etsi/102200_102299/102223/19.00.00_60/ts_102223v190000p.pdf
etsi19 102225 url:$etsi/102200_102299/102225/19.00.00_60/ts_102225v190000p.pdf
etsi19 102226 url:$etsi/102200_102299/102226/19.00.00_60/ts_102226v190000p.pdf
etsi19 102241 url:$etsi/102200_102299/102241/18.01.00_60/ts_102241v180100p.pdf
etsi 102483 url:$etsi/102400_102499/102483/12.00.00_60/ts_102483v120000p.pdf
etsi 102600 url:$etsi/102600_102699/102600/10.01.00_60/ts_102600v100100p.pdf
etsi 102613 url:$etsi/102600_102699/102613/16.00.00_60/ts_102613v160000p.pdf
etsi 102622 url:$etsi/102600_102699/102622/15.00.00_60/ts_102622v150000p.pdf
etsi 102705 url:$etsi/102700_102799/102705/18.00.00_60/ts_102705v180000p.pdf
3gpp19 31.101 3gpp:j
3gpp19 31.102 3gpp:j
3gpp19 31.103 3gpp:j
3gpp19 31.111 3gpp:j
3gpp19 31.115 3gpp:j
3gpp19 31.116 3gpp:j
3gpp19 31.121 3gpp:j
3gpp19 31.122 3gpp:j
3gpp19 31.124 3gpp:j
3gpp19 31.130 3gpp:j
3gpp19 31.133 3gpp:j
3gpp19 33.102 3gpp:j
3gpp19 33.220 3gpp:j
3gpp19 33.501 3gpp:j
3gpp19 23.003 3gpp:j
3gpp19 23.122 3gpp:j
3gpp19 24.368 3gpp:j
3gpp19 24.501 3gpp:j
3gpp19 24.502 3gpp:j
3gpp19 24.555 3gpp:j
3gpp19 24.575 3gpp:j
3gpp19 24.578 3gpp:j
3gpp19 26.346 3gpp:j
3gpp19 35.234 3gpp:j
3gpp19 35.235 3gpp:j
3gpp19 35.236 3gpp:j
bsi TR-03110-3 url:$bsi/BSI_TR-03110_Part-3-V2_2.pdf?__blob=publicationFile
bsi TR-03111 url:$bsi111/BSI-TR-03111_V-2-1_pdf.pdf?__blob=publicationFile
itu X.680 url:$itu/dologin_pub.asp?lang=e&id=T-REC-X.680-202102-I!!PDF-E&type=items#T-REC-X.680-202102.pdf
itu X.520 url:$itu/dologin_pub.asp?lang=e&id=T-REC-X.520-201910-I!!PDF-E&type=items#T-REC-X.520-201910.pdf
itu E.118 url:$itu/dologin_pub.asp?lang=e&id=T-REC-E.118-202509-I!!PDF-E&type=items#T-REC-E.118-202509.pdf
itu E.212 url:$itu/dologin_pub.asp?lang=e&id=T-REC-E.212-202406-I!!PDF-E&type=items#T-REC-E.212-202406.pdf
itu X.690 url:$itu/dologin_pub.asp?lang=e&id=T-REC-X.690-202102-I!!PDF-E&type=items#T-REC-X.690-202102.pdf
EOF
}

selected() {
	entry=$1
	shift
	[ $# -eq 0 ] && return 0
	for p in "$@"; do
		case "$entry" in
		*"$p"*) return 0 ;;
		esac
	done
	return 1
}

# The newest archive file of a 3GPP specification for one release letter.
# Version digits run 0-9 then a-z, which sorts right as plain text.
tgpp_url() {
	num=$1
	rel=$2
	compact=$(echo "$num" | tr -d .)
	dir="$tgpp/${num%%.*}_series/$num"
	file=$(curl -fsSL "$dir/" | grep -oE "$compact-$rel[0-9a-z]{2}\\.zip" |
		sort -u | tail -1)
	[ -n "$file" ] || return 1
	echo "$dir/$file"
}

failed=0
entries=$(list)
while read -r group name where; do
	selected "$group $name" "$@" || continue
	case "$where" in
	url:*)
		url=${where#url:}
		;;
	3gpp:*)
		if ! url=$(tgpp_url "$name" "${where#3gpp:}"); then
			echo "not found: $group $name" >&2
			failed=1
			continue
		fi
		;;
	esac
	mkdir -p "$out/$group"
	case "$url" in
	*#*)
		file=${url##*#}
		url=${url%#*}
		;;
	*)
		file=${url##*/}
		file=${file%%\?*}
		;;
	esac
	dest="$out/$group/$file"
	if [ -s "$dest" ]; then
		echo "have $group/$file"
		continue
	fi
	echo "get  $group/$file"
	if ! curl -fsSL --retry 2 -o "$dest.part" "$url"; then
		rm -f "$dest.part"
		echo "failed: $url" >&2
		failed=1
		continue
	fi
	mv "$dest.part" "$dest"
done <<EOF
$entries
EOF
exit "$failed"
