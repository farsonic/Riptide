#!/bin/sh
# Riptide - build the stack comparison kit: one drawer (and an LHA of it)
# to copy to a real Amiga, plus the PC half. On the Amiga you double-click
# Install; it reboots once per stack, measures each the same way and sends
# the results to stackbench-peer.py on the PC, which writes the report.
#
#   tools/stackbench/make-kit.sh --address A.B.C.D --peer P.Q.R.S [options] OUTDIR
#
#   --device NAME   the Amiga's SANA-II driver (a2065.device, ...; default
#                   uaenet.device)
#   --unit N        its unit (0)
#   --address IP    the address every stack gets (static: the same for all)
#   --netmask M     (255.255.255.0)
#   --gateway G     default route (default: the peer)
#   --peer IP       the PC that runs stackbench-peer.py
#   --stacks LIST   which, in this order (default: riptide amitcp, plus
#                   roadshow when its archive is given and any --dir or
#                   --archive stack); "all" adds amitcp_ng aminetxduo
#                   prismnet tolunnet miami. Miami always runs first (stack_miami)
#   --roadshow FILE your Roadshow archive (the demo, Roadshow-Demo-1.15.lha,
#                   from roadshow.apc-tcp.de, or the full version). Its terms
#                   forbid passing it on: the kit takes it from your copy.
#   --dir NAME=DIR  a stack you unpacked or built yourself
#   --archive NAME=FILE  a stack's .lha or .zip instead of the download
#   --github NAME=OWNER/REPO  where its releases are (amitcp_ng
#                   MW0MWZ/AmiTCP_NG, aminetxduo tinic/AmiNetXDuo, prismnet
#                   rondoval/lwip-amiga, tolunnet tolon/tolunnet). The
#                   newest release with an .lha (else .zip) that isn't
#                   source or another OS is taken;
#                   files are found by name, a 68020 build first
#   --riptide DIR   Riptide's Amiga build: Riptide, stackbench, stackprobe
#                   (build/amiga-gcc, the release build)
#   --tools DIR     netbench and udpblast (build/amiga: the vbcc build, whose
#                   netbench also measures the CPU time left idle)
#   --bytes N --repeat N --udpcount N   test sizes (2097152, 3, 3000)
#   --machine TEXT  shown in the report ("A1200, Blizzard 1230 50 MHz, ...")
#
# AmiTCP 3.0b2 and Miami come from Aminet, the GitHub stacks from their
# releases (GITHUB_API overrides api.github.com, for tests), all into
# OUTDIR/downloads. Downloads are only unpacked, each into its own
# directory; nothing from them runs on the PC. Needs curl, an LHA unpacker
# (lhasa or lha), python3; an LHA writer (lha or jlha) for the archive.
#
# OUTDIR/StackBench/       the Amiga drawer (also OUTDIR/StackBench.lha)
# OUTDIR/StackBench-PC/    stackbench-peer.py and what it needs
# SPDX-License-Identifier: GPL-2.0-only
set -eu
top=$(cd "$(dirname "$0")/../.." && pwd)
DEVICE=uaenet.device UNIT=0 ADDR= MASK=255.255.255.0 GW= PEER= STACKS= ROADSHOW=
RIPTIDE=$top/build/amiga-gcc TOOLS=$top/build/amiga BYTES=2097152 REPEAT=3 UDPCOUNT=3000 MACHINE="not given" DIRS=
ARCHIVES= GITHUB=
PYTHON=${PYTHON:-python3}
die() { echo "make-kit: $*" >&2; exit 1; }
while [ $# -gt 1 ]; do
	case $1 in
	--device) DEVICE=$2 ;;
	--unit) UNIT=$2 ;;
	--address) ADDR=$2 ;;
	--netmask) MASK=$2 ;;
	--gateway) GW=$2 ;;
	--peer) PEER=$2 ;;
	--stacks) STACKS=$2 ;;
	--roadshow) ROADSHOW=$2 ;;
	--dir) DIRS="$DIRS $2" ;;
	--archive) ARCHIVES="$ARCHIVES $2" ;;
	--github) GITHUB="$GITHUB $2" ;;
	--riptide) RIPTIDE=$2 ;;
	--tools) TOOLS=$2 ;;
	--bytes) BYTES=$2 ;;
	--repeat) REPEAT=$2 ;;
	--udpcount) UDPCOUNT=$2 ;;
	--machine) MACHINE=$2 ;;
	*) die "unknown option $1 (see the top of $0)" ;;
	esac
	shift 2
done
[ $# -eq 1 ] || die "usage: $0 --address IP --peer IP [options] OUTDIR"
OUT=$1
ip_ok() { echo "$1" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$'; }
ip_ok "$ADDR" || die "--address A.B.C.D is needed (the Amiga's address on your network)"
ip_ok "$PEER" || die "--peer A.B.C.D is needed (this PC's address)"
GW=${GW:-$PEER}
ip_ok "$GW" && ip_ok "$MASK" || die "bad --gateway or --netmask"
echo "$UNIT$BYTES$REPEAT$UDPCOUNT" | grep -Eq '^[0-9]+$' || die "--unit, --bytes, --repeat, --udpcount are numbers"
echo "$DEVICE" | grep -Eq '^[A-Za-z0-9_./-]+$' || die "bad --device"
if [ -z "$STACKS" ] || [ "$STACKS" = all ]; then
	all=$STACKS
	STACKS="riptide amitcp"
	[ -n "$ROADSHOW" ] && STACKS="$STACKS roadshow"
	if [ "$all" = all ]; then
		STACKS="$STACKS amitcp_ng aminetxduo prismnet tolunnet miami"
	fi
	for d in $DIRS $ARCHIVES; do
		case " $STACKS " in *" ${d%%=*} "*) ;; *) STACKS="$STACKS ${d%%=*}" ;; esac
	done
fi
case " $STACKS " in   # see stack_miami
*" miami "*) STACKS="miami $(echo " $STACKS " | sed 's/ miami / /')" ;;
esac
for f in Riptide stackbench stackprobe; do
	[ -f "$RIPTIDE/$f" ] || die "$RIPTIDE/$f missing: make -f Makefile.amiga TOOLCHAIN=gcc (or --riptide DIR)"
done
for f in netbench udpblast; do
	[ -f "$TOOLS/$f" ] || die "$TOOLS/$f missing: make -f Makefile.amiga (or --tools DIR)"
done
mask_bits() {  # 255.255.255.0 -> 24
	echo "$1" | awk -F. '{ n = 0; for (i = 1; i <= 4; i++) { v = $i; while (v > 0) { n += v % 2; v = int(v / 2) } } print n }'
}
dir_of() { for d in $DIRS; do [ "${d%%=*}" = "$1" ] && { echo "${d#*=}"; return; }; done; echo ""; }

mkdir -p "$OUT/downloads"
OUT=$(cd "$OUT" && pwd)
kit=$OUT/StackBench
pc=$OUT/StackBench-PC
rm -rf "$kit" "$pc" "$OUT/unpack"
mkdir -p "$kit/bin" "$kit/stacks" "$kit/results" "$pc" "$OUT/unpack"
cp "$RIPTIDE/Riptide" "$RIPTIDE/stackbench" "$RIPTIDE/stackprobe" "$TOOLS/netbench" "$TOOLS/udpblast" "$kit/bin/"

unpack() {   # archive -> a new directory of its own; prints it
	u=$OUT/unpack/$2
	mkdir -p "$u"
	if command -v lhasa >/dev/null 2>&1; then
		(cd "$u" && lhasa x "$1" >/dev/null) || die "cannot unpack $1"
	else
		(cd "$u" && lha xq "$1" >/dev/null) || die "cannot unpack $1"
	fi
	echo "$u"
}
fetch() {    # Aminet path -> OUTDIR/downloads/file
	f=$OUT/downloads/$(basename "$1")
	[ -s "$f" ] || curl -fsSL -o "$f" "https://aminet.net/$1" || die "cannot fetch aminet.net/$1"
	echo "$f"
}

# ---- one function per stack: files into $k (the stack's drawer, on the
# Amiga StackBench:stacks/NAME, $K below), start commands on stdout. The
# stack's own LIBS:/DEVS: drawers go in front of the system's for this
# boot only (an Assign list; SYS:Libs and SYS:Devs stay in it).
front() {    # NAME: first, then the system's drawer
	echo "Assign $1: $2"
	echo "Assign $1: SYS:$3 ADD"
}

stack_riptide() {
	echo "riptide	this tree, $(git -C "$top" describe --always --dirty 2>/dev/null || echo 'not a git checkout')" >> "$OUT/unpack/versions"
	cat > "$k/riptide.conf" <<-CONF
	hostname stackbench
	interface eth0 device=$DEVICE unit=$UNIT
	ifconfig eth0 $ADDR/$(mask_bits "$MASK") up
	route add default $GW
	mdns off
	ntp off
	CONF
	echo "Run >$R/stack.log StackBench:bin/Riptide CONFIG=$K/riptide.conf"
}

stack_amitcp() {
	a=$(unpack "$(fetch comm/net/AmiTCP-bin-30b2.lha)" amitcp)
	echo "amitcp	AmiTCP 3.0b2 (Aminet comm/net/AmiTCP-bin-30b2)" >> "$OUT/unpack/versions"
	[ -d "$a/AmiTCP-3.0b2" ] || die "AmiTCP-bin-30b2.lha: no AmiTCP-3.0b2 drawer in it"
	cp -R "$a/AmiTCP-3.0b2" "$k/AmiTCP"
	printf 'HOST %s stackbench\n' "$ADDR" > "$k/AmiTCP/db/netdb-myhost"
	sed -i.bak 's#^WITH \([a-z.-]*\)#WITH AmiTCP:db/\1#' "$k/AmiTCP/db/netdb" && rm -f "$k/AmiTCP/db/netdb.bak"
	# AmiTCP names interfaces by the first word: "sb0" is the SANA-II unit
	printf 'sb dev=%s unit=%s\n' "$DEVICE" "$UNIT" >> "$k/AmiTCP/db/interfaces"
	echo "Assign AmiTCP: $K/AmiTCP"
	echo 'Assign LIBS: AmiTCP:libs ADD'
	echo 'Assign DEVS: AmiTCP:devs ADD'
	echo "Run >$R/stack.log AmiTCP:AmiTCP"
	echo 'SYS:Rexxc/WaitForPort AMITCP'
	echo "AmiTCP:bin/ifconfig lo0 localhost >$R/start.log"
	echo "AmiTCP:bin/route add localhost localhost >>$R/start.log"
	echo "AmiTCP:bin/ifconfig sb0 $ADDR netmask $MASK >>$R/start.log"
	echo "AmiTCP:bin/route add default $GW >>$R/start.log"
	echo "AmiTCP:bin/netstat -in >>$R/start.log"
}

stack_roadshow() {
	[ -f "$ROADSHOW" ] || die "roadshow: give your archive with --roadshow FILE"
	a=$(unpack "$(cd "$(dirname "$ROADSHOW")" && pwd)/$(basename "$ROADSHOW")" roadshow)
	echo "roadshow	$(basename "$ROADSHOW") (your archive)" >> "$OUT/unpack/versions"
	w=$(find "$a" -maxdepth 3 -type d -name Workbench | head -1)
	[ -n "$w" ] && [ -f "$w/Libs/bsdsocket.library" ] && [ -f "$w/C/AddNetInterface" ] ||
		die "roadshow: no Workbench/Libs/bsdsocket.library and Workbench/C/AddNetInterface in $ROADSHOW"
	mkdir -p "$k/Libs" "$k/C" "$k/Devs/NetInterfaces"
	cp "$w/Libs/bsdsocket.library" "$k/Libs/"
	[ -f "$w/Libs/usergroup.library" ] && cp "$w/Libs/usergroup.library" "$k/Libs/"
	for c in AddNetInterface ShowNetStatus NetShutdown; do
		[ -f "$w/C/$c" ] && cp "$w/C/$c" "$k/C/"
	done
	cp -R "$w/Devs/Internet" "$k/Devs/"
	printf 'default %s\n' "$GW" >> "$k/Devs/Internet/routes"
	printf 'device=%s\nunit=%s\naddress=%s\nnetmask=%s\nrequiresinitdelay=no\n' \
		"$DEVICE" "$UNIT" "$ADDR" "$MASK" > "$k/Devs/NetInterfaces/sb0"
	front LIBS "$K/Libs" Libs
	front DEVS "$K/Devs" Devs
	echo "$K/C/AddNetInterface DEVS:NetInterfaces/sb0 >$R/start.log"
	echo "$K/C/ShowNetStatus >>$R/start.log"
}

# ---- stacks from GitHub releases (fetched here, on the PC) or from an
# archive or drawer you give; their files are found by name, so the
# archive's layout does not matter
github_of() {
	for d in $GITHUB; do [ "${d%%=*}" = "$1" ] && { echo "${d#*=}"; return; }; done
	case $1 in
	amitcp_ng) echo MW0MWZ/AmiTCP_NG ;;
	aminetxduo) echo tinic/AmiNetXDuo ;;
	prismnet) echo rondoval/lwip-amiga ;;
	tolunnet) echo tolon/tolunnet ;;
	esac
}
archive_of() { for d in $ARCHIVES; do [ "${d%%=*}" = "$1" ] && { echo "${d#*=}"; return; }; done; echo ""; }
gh_fetch() {  # NAME OWNER/REPO -> the newest release's .lha (else .zip) in downloads/
	api=${GITHUB_API:-https://api.github.com}
	j=$OUT/downloads/$1.releases.json
	curl -fsSL -H 'Accept: application/vnd.github+json' -o "$j" "$api/repos/$2/releases?per_page=15" ||
		die "$1: cannot read the releases of github.com/$2 (offline? or give --archive $1=FILE)"
	pick=$($PYTHON -I - "$j" <<-'PY'
	import json, sys
	rel = json.load(open(sys.argv[1]))
	def ok(n):
	    n = n.lower()
	    return not any(w in n for w in ('src', 'source', 'sdk', 'debug', 'aros', 'os4', 'morphos'))
	for r in rel if isinstance(rel, list) else []:
	    assets = [a for a in r.get('assets', []) if ok(a.get('name', ''))]
	    for ext in ('.lha', '.zip'):
	        for a in assets:
	            if a['name'].lower().endswith(ext):
	                print('%s\t%s\t%s' % (r.get('tag_name', '?'), a['name'], a['browser_download_url']))
	                sys.exit(0)
	sys.exit(1)
	PY
	) || die "$1: no release of github.com/$2 has an .lha or .zip to download (give --archive $1=FILE)"
	tag=$(echo "$pick" | cut -f1)
	name=$(echo "$pick" | cut -f2 | tr -c 'A-Za-z0-9._\n-' _)
	url=$(echo "$pick" | cut -f3)
	f=$OUT/downloads/$name
	[ -s "$f" ] || curl -fsSL -o "$f" "$url" || die "$1: cannot download $url"
	echo "$1	github.com/$2 $tag ($name)" >> "$OUT/unpack/versions"
	echo "$f"
}
unpack_any() {  # archive NAME -> its own directory
	case $1 in
	*.zip|*.ZIP)
		u=$OUT/unpack/$2
		mkdir -p "$u"
		# zipfile drops absolute paths and ".." from member names
		$PYTHON -I -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$1" "$u" ||
			die "cannot unpack $1"
		echo "$u" ;;
	*) unpack "$1" "$2" ;;
	esac
}
stack_src() {  # NAME -> a directory with the stack's files
	d=$(dir_of "$1")
	if [ -n "$d" ]; then
		[ -d "$d" ] || die "$1: --dir $d is not a directory"
		echo "$1	$d (your drawer)" >> "$OUT/unpack/versions"
		echo "$d"
		return
	fi
	a=$(archive_of "$1")
	if [ -n "$a" ]; then
		[ -f "$a" ] || die "$1: --archive $a not found"
		echo "$1	$(basename "$a") (your archive)" >> "$OUT/unpack/versions"
		unpack_any "$(cd "$(dirname "$a")" && pwd)/$(basename "$a")" "$1"
		return
	fi
	r=$(github_of "$1")
	[ -n "$r" ] || die "$1: give --dir $1=DIR or --archive $1=FILE"
	unpack_any "$(gh_fetch "$1" "$r")" "$1"
}
pick() {  # DIR FILENAME [optional] -> the file; a 68020 build before others
	p=$(find "$1" -type f -iname "$2" ! -name '*.info' | awk '{ print (/(^|[^0-9])0?20([^0-9]|$)|68020/ ? 0 : 1) "\t" length($0) "\t" $0 }' |
		sort -n | head -1 | cut -f3)
	if [ -z "$p" ] && [ "${3:-}" != optional ]; then
		echo "make-kit: no $2 in $1; it has:" >&2
		find "$1" -type f ! -name '*.info' | sed "s#^$1/#  #" | head -40 >&2
		exit 1
	fi
	[ -n "$p" ] && echo "make-kit:   $2 <- ${p#$1/}" >&2
	echo "$p"
}
pick_dir() { find "$1" -type d -iname "$2" | awk '{ print length($0) "\t" $0 }' | sort -n | head -1 | cut -f2; }

stack_amitcp_ng() {
	src=$(stack_src amitcp_ng)
	mkdir -p "$k/Libs" "$k/Devs/NetInterfaces" "$k/C"
	cp "$(pick "$src" bsdsocket.library)" "$k/Libs/"
	u=$(pick "$src" usergroup.library optional); [ -n "$u" ] && cp "$u" "$k/Libs/"
	cp "$(pick "$src" AddNetInterface)" "$k/C/"
	db=$(pick_dir "$src" db); [ -n "$db" ] && cp -R "$db" "$k/db"
	d=$(pick_dir "$src" Devs)
	if [ -n "$d" ]; then
		cp -R "$d/." "$k/Devs/"
	else
		i=$(pick_dir "$src" Internet); [ -n "$i" ] && cp -R "$i" "$k/Devs/Internet"
	fi
	printf 'device=%s\nunit=%s\naddress=%s\nnetmask=%s\ngateway=%s\n' "$DEVICE" "$UNIT" "$ADDR" "$MASK" "$GW" \
		> "$k/Devs/NetInterfaces/sb0"
	echo "Assign AmiTCP: $K"
	front LIBS "$K/Libs" Libs
	front DEVS "$K/Devs" Devs
	echo "$K/C/AddNetInterface sb0 >$R/start.log"
}

stack_aminetxduo() {
	src=$(stack_src aminetxduo)
	mkdir -p "$k/Libs" "$k/C" "$k/Devs/NetInterfaces"
	cp "$(pick "$src" bsdsocket.library)" "$k/Libs/"
	for f in usergroup.library tls.library; do
		u=$(pick "$src" $f optional); [ -n "$u" ] && cp "$u" "$k/Libs/"
	done
	c=$(dirname "$(pick "$src" AddNetInterface)")
	for f in "$c"/*; do [ -f "$f" ] && cp "$f" "$k/C/"; done
	i=$(pick_dir "$src" Internet); [ -n "$i" ] && cp -R "$i" "$k/Devs/Internet"
	printf 'DEVICE=%s\nUNIT=%s\nCONFIGURE=STATIC\nADDRESS=%s\nNETMASK=%s\nGATEWAY=%s\n' \
		"$DEVICE" "$UNIT" "$ADDR" "$MASK" "$GW" > "$k/Devs/NetInterfaces/sb0"
	front LIBS "$K/Libs" Libs
	front DEVS "$K/Devs" Devs
	echo "$K/C/AddNetInterface DEVS:NetInterfaces/sb0 >$R/start.log"
}

stack_prismnet() {
	src=$(stack_src prismnet)
	mkdir -p "$k/Libs" "$k/C" "$k/env/interfaces"
	cp "$(pick "$src" bsdsocket.library)" "$k/Libs/"
	u=$(pick "$src" usergroup.library optional); [ -n "$u" ] && cp "$u" "$k/Libs/"
	cp "$(pick "$src" PrismNet)" "$k/C/PrismNet"
	printf 'AUTOSTART=YES\nCOMMAND=%s/C/PrismNet\n' "$K" > "$k/env/startup"
	printf 'stackbench\n' > "$k/env/hostname"
	printf '127.0.0.1 localhost\n%s stackbench\n' "$ADDR" > "$k/env/hosts"
	: > "$k/env/dns"
	printf 'DEFAULT %s\n' "$GW" > "$k/env/routes"
	printf 'DEVICE=%s UNIT=%s\nCONFIG=STATIC ADDRESS=%s NETMASK=%s GATEWAY=%s\n' \
		"$DEVICE" "$UNIT" "$ADDR" "$MASK" "$GW" > "$k/env/interfaces/sb0"
	front LIBS "$K/Libs" Libs
	echo "Copy $K/env ENV:PrismNet ALL QUIET"
	echo "$K/C/PrismNet START >$R/start.log"
	echo 'Wait 3'
}

stack_tolunnet() {
	src=$(stack_src tolunnet)
	mkdir -p "$k/Devs" "$k/C"
	cp "$(pick "$src" tolunnet)" "$k/C/tolunnet"
	printf 'DEVICE=%s\nUNIT=%s\nDHCP=NO\nIP=%s\nNETMASK=%s\nGATEWAY=%s\nHOSTNAME=stackbench\n' \
		"$DEVICE" "$UNIT" "$ADDR" "$MASK" "$GW" > "$k/Devs/tolunnet.config"
	front DEVS "$K/Devs" Devs
	echo "Run <NIL: >$R/stack.log $K/C/tolunnet"
	echo 'Wait 5'
}

# Miami 3.2b (evaluation), all from Aminet: the 68020 program, MiamiInit
# from the main archive, the GTLayout GUI modules (no MUI needed). Its
# Ethernet settings can only come from MiamiInit (Miami's ASCII import
# has no SANA-II fields), so the kit has a Setup-Miami icon: run it once
# on the Amiga and save. Without that, Miami's boot reboots straight on
# to the next stack, so Miami runs first and a later stack ends the run.
stack_miami() {
	p=$(unpack "$(fetch comm/tcp/Miami32b-020.lha)" miami-020)
	m=$(unpack "$(fetch comm/tcp/Miami32b2-main.lha)" miami-main)
	g=$(unpack "$(fetch comm/tcp/Miami32b-GTL.lha)" miami-gtl)
	echo "miami	Miami 3.2b evaluation (Aminet comm/tcp/Miami32b-020, -main, -GTL)" >> "$OUT/unpack/versions"
	mkdir -p "$k/Libs"
	cp "$(pick "$p" Miami.020)" "$k/Miami"
	cp "$(pick "$m" MiamiInit)" "$k/MiamiInit"
	for f in "$(dirname "$(pick "$m" miamibpf.library)")"/*.library; do cp "$f" "$k/Libs/"; done
	cp "$(pick "$g" GTLayout.MiamiGui)" "$(pick "$g" GTLayout.MiamiToolsGui)" "$(pick "$g" gtlayout.library)" "$k/Libs/"
	cat > "$kit/Setup-Miami" <<-SETUP
	; StackBench: make Miami's settings once with MiamiInit. Choose your
	; network card ($DEVICE unit $UNIT), a static address $ADDR, netmask
	; $MASK, gateway $GW, and save the config where it suggests
	; (Miami:MiamiInit.config).
	Assign Miami: stacks/miami
	Assign LIBS: stacks/miami/Libs ADD
	Miami:MiamiInit
	If EXISTS Miami:MiamiInit.config
	  Echo "StackBench: Miami is set up. You can Install now."
	Else
	  Echo "StackBench: no MiamiInit.config saved; Miami is not set up yet."
	EndIf
	Assign LIBS: stacks/miami/Libs REMOVE
	Assign Miami: REMOVE
	SETUP
	$PYTHON "$top/tools/mkicon.py" project "$kit/Setup-Miami.info" --image install --tool C:IconX --pos 320,10 \
		--tooltype 'WINDOW=CON:0/40/640/120/StackBench/AUTO/WAIT/CLOSE'
	echo "Assign Miami: $K"
	echo 'If NOT EXISTS Miami:MiamiInit.config'
	echo '  Echo "StackBench: Miami is not set up (double-click Setup-Miami first); on to the next stack"'
	echo '  StackBench:bin/stackbench REBOOT'
	echo 'EndIf'
	front LIBS "$K/Libs" Libs
	echo 'SYS:System/RexxMast >NIL:'
	echo "Run >$R/stack.log Miami:Miami IMPORTMIAMIINIT=Miami:MiamiInit.config SAVESETTINGS NOGUI"
	echo 'SYS:Rexxc/WaitForPort MIAMI.1'
	echo 'Wait 3'
	echo "SYS:Rexxc/RX \"address 'MIAMI.1' 'ONLINE'\" >$R/start.log"
	echo 'Wait 5'
	echo "SYS:Rexxc/RX \"address 'MIAMI.1' 'ISONLINE'; say 'ISONLINE rc' rc\" >>$R/start.log"
}

: > "$kit/stacks.list"
for s in $STACKS; do
	case $s in riptide|amitcp|roadshow|amitcp_ng|aminetxduo|prismnet|tolunnet|miami) ;;
	*) die "unknown stack $s (riptide amitcp roadshow amitcp_ng aminetxduo prismnet tolunnet miami, or all)" ;;
	esac
	k=$kit/stacks/$s
	K=StackBench:stacks/$s
	R=StackBench:results/$s
	mkdir -p "$k"
	start=$OUT/unpack/$s.start
	"stack_$s" > "$start"
	echo "$s" >> "$kit/stacks.list"
	nb="StackBench:bin/netbench -n $BYTES"
	{
		echo "; StackBench: $s (written by tools/stackbench/make-kit.sh)"
		echo 'FailAt 30'
		echo 'Stack 65536'
		echo "MakeDir $R >NIL:"
		echo "Delete $R/#? QUIET >NIL:"
		cat "$start"
		echo "StackBench:bin/netbench -W 120 >$R/ready"
		echo "Echo up >$R/up"
		i=1
		while [ $i -le 12 ]; do     # the link may take a while
			echo "StackBench:bin/netbench -n 65536 -l warmup -d $PEER 7900 >>$R/warmup"
			echo 'If NOT FAIL'
			echo '  Skip ready'
			echo 'EndIf'
			echo 'StackBench:bin/netbench -s 5'
			i=$((i + 1))
		done
		echo 'Lab ready'
		echo "StackBench:bin/stackbench HELLO $PEER $s"
		i=1
		while [ $i -le "$REPEAT" ]; do
			echo "$nb -I -l run$i -d $PEER 7900 >>$R/nb.txt"
			echo "$nb -I -l run$i -u $PEER 7900 >>$R/nb.txt"
			i=$((i + 1))
		done
		echo "StackBench:bin/udpblast -n $UDPCOUNT -s 1400 -l udp $PEER 7901 >>$R/udp.txt"
		echo 'StackBench:bin/netbench -s 3'
		echo "StackBench:bin/netbench -L -n $BYTES -l loop >>$R/loop.txt"
		echo "StackBench:bin/stackprobe PERF PEER=$PEER JSON=$R/stackprobe.json >$R/stackprobe.txt"
		echo "StackBench:bin/stackbench PING $PEER"
		echo "Echo done >$R/zz_done"
		echo "StackBench:bin/stackbench SEND $PEER $R $s"
		echo "StackBench:bin/stackbench END $PEER"
		echo 'StackBench:bin/stackbench REBOOT'
	} > "$k/bench"
	echo "make-kit: $s"
done

cat > "$kit/run" <<'EOF'
; StackBench: run from S:User-Startup while a run is on
FailAt 30
StackBench:bin/stackbench NEXT
Execute T:sb-next
EOF
cat > "$kit/done" <<'EOF'
; StackBench: every stack has run
StackBench:bin/stackbench UNINSTALL
Echo "StackBench: finished. The report is on the PC (stackbench-peer.py)."
EOF
cat > "$kit/Install" <<'EOF'
; StackBench: install the run and reboot into the first stack
bin/stackbench INSTALL REBOOT
EOF
cat > "$kit/Uninstall" <<'EOF'
; StackBench: stop a run; the next boot is a normal one
bin/stackbench UNINSTALL
EOF
cat > "$kit/ReadMe" <<EOF
StackBench - the Riptide stack comparison kit

Stacks, in this order: $STACKS
This Amiga: $ADDR netmask $MASK, gateway $GW, $DEVICE unit $UNIT
The PC: $PEER (it runs stackbench-peer.py)

1. On the PC: python3 stackbench-peer.py   (in the StackBench-PC folder)
2. Copy this drawer anywhere on the Amiga's hard disk.
3. Double-click Install. The Amiga reboots once per stack (about 5
   minutes each), then boots as normal. The report is on the PC:
   StackBench-PC/results/REPORT.md.

Ctrl-C in the boot window during "stack N of M" stops the run.
Uninstall does the same from Workbench. Results also stay in
StackBench/results on the Amiga.

What it changes: a block at the top of S:User-Startup (the old file is
kept as S:User-Startup.stackbench) and ENVARC:StackBench. Both go when
the run ends. Each stack's libraries and settings stay in this drawer;
the system's LIBS: and DEVS: are only put behind them for one boot.
Start the run with no other TCP/IP stack started by the system: a
stack started from S:Startup-Sequence before User-Startup gets in the way,
and LIBS:bsdsocket.library (an installed Roadshow) stops AmiTCP.
EOF
$PYTHON "$top/tools/mkicon.py" drawer "$OUT/StackBench.info" --image drawer --window 60,40,420,120
$PYTHON "$top/tools/mkicon.py" project "$kit/Install.info" --image install --tool C:IconX --pos 20,10 \
	--tooltype 'WINDOW=CON:0/40/640/160/StackBench/AUTO/WAIT/CLOSE'
$PYTHON "$top/tools/mkicon.py" project "$kit/Uninstall.info" --image install --tool C:IconX --pos 120,10 \
	--tooltype 'WINDOW=CON:0/40/640/100/StackBench/AUTO/WAIT/CLOSE'
$PYTHON "$top/tools/mkicon.py" project "$kit/ReadMe.info" --image doc --tool SYS:Utilities/MultiView --pos 220,10

cp "$top/tools/stackbench/stackbench-peer.py" "$top/tests/amiga/speedcmp_report.py" \
   "$top/tools/speedcmp_table.py" "$top/tools/stackprobe_compare.py" "$pc/"
touch "$OUT/unpack/versions"
$PYTHON -I - "$pc/kit.json" "$STACKS" "$BYTES" "$REPEAT" "$UDPCOUNT" "$MACHINE" "$ADDR" "$PEER" "$OUT/unpack/versions" <<'PY'
import json, sys
p, stacks, b, r, u, m, a, peer, vf = sys.argv[1:]
versions = dict(l.rstrip('\n').split('\t', 1) for l in open(vf) if '\t' in l)
json.dump({'stacks': stacks.split(), 'bytes': int(b), 'repeat': int(r), 'udpcount': int(u),
           'machine': m, 'amiga': a, 'peer': peer, 'versions': versions}, open(p, 'w'), indent=1)
PY
rm -rf "$OUT/unpack"

# the LHA (an LHA writer: "LHa for UNIX" or jlha)
rm -f "$OUT/StackBench.lha"
if command -v lha >/dev/null 2>&1 && lha --version 2>&1 | grep -q "LHa for UNIX"; then
	(cd "$OUT" && lha -aq2o5 StackBench.lha StackBench.info StackBench >/dev/null)
elif command -v jlha >/dev/null 2>&1; then
	(cd "$OUT" && jlha a2o5q StackBench.lha StackBench.info $(find StackBench -type f | LC_ALL=C sort) >/dev/null 2>&1)
fi
[ -f "$OUT/StackBench.lha" ] && echo "make-kit: $OUT/StackBench.lha (unpack it on the Amiga)" ||
	echo "make-kit: no LHA writer (lha or jlha): copy $kit and StackBench.info over yourself"
echo "make-kit: $pc (run: python3 $pc/stackbench-peer.py)"
