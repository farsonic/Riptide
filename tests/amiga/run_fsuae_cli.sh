#!/bin/sh
# Riptide - the command-line options run_fsuae_tools.sh leaves out, on
# FS-UAE with the AROS Kickstart: the Riptide command's NTP, MDNS,
# TIMEZONE, DNS, BACKGROUND and HELP verbs, Ctrl-C and Ctrl-F, and the
# rest of ip, ifconfig, route, arp, netstat, ping, traceroute, host,
# hostname, sysctl, nc and rtdiag. The same machine as run_fsuae_tools.sh
# (loopback plus a uaenet.device interface that sends but never receives).
#
#   tests/amiga/run_fsuae_cli.sh [BUILDDIR] [TIMEOUT_SECONDS]
#
# Needs vbcc + NDK for tests/amiga/tbreak.c (Ctrl-C/Ctrl-F: the AROS ROM
# has no Break). Every output is saved on DH0:out/ and checked here.
# SPDX-License-Identifier: GPL-2.0-only
set -u
BUILD=${1:-build/amiga}
TIMEOUT=${2:-1500}
TOOLS="ip ifconfig route arp netstat traceroute ping host sysctl hostname nc rtdiag ftp"
command -v fs-uae >/dev/null 2>&1 || { echo "SKIP: fs-uae not installed"; exit 0; }
for f in Riptide rtcheck $TOOLS; do
	[ -f "$BUILD/$f" ] || { echo "SKIP: $BUILD/$f not built"; exit 0; }
done
VBCC=${VBCC:-/opt/vbcc}
NDK=${NDK:-/opt/ndk3.2}
[ -x "$VBCC/bin/vc" ] || { echo "SKIP: vbcc not found (tbreak)"; exit 0; }
work=$(mktemp -d "${TMPDIR:-/tmp}/riptide-cli.XXXXXX")
dh0=$work/dh0
mkdir -p "$dh0/C" "$dh0/S" "$dh0/out" "$dh0/T"
for f in Riptide rtcheck $TOOLS; do cp "$BUILD/$f" "$dh0/C/"; done
PATH=$VBCC/bin:$PATH VBCC=$VBCC "$VBCC/bin/vc" +aos68k -O2 -I"$NDK/Include_H" \
	-o "$dh0/C/tbreak" "$(dirname "$0")/tbreak.c" -lamiga || { echo "FAIL: cannot build tbreak"; exit 1; }
cat > "$dh0/S/riptide.conf" <<'CONF'
hostname aros-test
domain test.lan
loglevel 2
host testhost 127.0.0.5
host localhost 127.0.0.1
interface eth0 device=uaenet.device unit=0
ifconfig eth0 10.0.2.15/24 up
route add default 10.0.2.2
nameserver 10.0.2.3
CONF
# One command per line: "NAME|COMMAND". Output goes to DH0:out/NAME.
# BG: started in the background (rtcheck START), its output to DH0:out/NAME
cat > "$work/cmds" <<'CMDS'
rt_help|Riptide HELP
rt_ntp|Riptide NTP STATUS
rt_ntp_server|Riptide NTP SERVER 10.0.2.123 pool.ntp.org
rt_ntp_interval|Riptide NTP INTERVAL 7200
rt_ntp_step|Riptide NTP STEP 250
rt_ntp_batt_off|Riptide NTP BATTCLOCK OFF
rt_ntp_on|Riptide NTP ON
rt_ntp2|Riptide NTP STATUS
rt_ntp_off|Riptide NTP OFF
rt_ntp_batt_on|Riptide NTP BATTCLOCK ON
rt_ntp3|Riptide NTP STATUS
rt_mdns_off|Riptide MDNS OFF
rt_mdns_st|Riptide MDNS STATUS
rt_mdns_on|Riptide MDNS ON
rt_mdns_st2|Riptide MDNS STATUS
rt_tz|Riptide TIMEZONE +02:30
rt_tz_show|Riptide TIMEZONE
rt_tz_neg|Riptide TIMEZONE -05:00
rt_tz_auto|Riptide TIMEZONE AUTO
rt_tz_show2|Riptide TIMEZONE
rt_tz_bad|Riptide TIMEZONE +25:00
rt_dns|Riptide DNS
rt_dns_edns_off|Riptide DNS EDNS OFF
rt_dns_tcp_off|Riptide DNS TCP OFF
rt_dns_negttl|Riptide DNS NEGTTL 60
rt_dns_failttl|Riptide DNS FAILTTL 15
rt_dns2|Riptide DNS STATUS
rt_dns_flush|Riptide DNS FLUSH
rt_dns_edns_on|Riptide DNS EDNS ON
rt_dns_tcp_on|Riptide DNS TCP ON
rt_dns_reset|Riptide DNS RESET
rt_dns3|Riptide DNS
rt_bg_ports|Riptide BACKGROUND port=8080,8081 lport=2121 mode=recv target=80
rt_bg_show|Riptide BACKGROUND
rt_bg_bad|Riptide BACKGROUND mode=bogus
rt_bg_clear|Riptide BACKGROUND CLEAR
rt_bg_show2|Riptide BACKGROUND
rt_ctrlf_brk|tbreak 0 F Riptide
ip_V|ip -V
ip_4a|ip -4 a
ip_f6a|ip -f inet6 a
ip_addr_add|ip addr add 10.0.3.15/24 dev eth0
ip_addr_add_brd|ip addr add 10.0.4.15/24 broadcast 10.0.4.127 dev eth0
ip_addr_replace|ip addr replace 10.0.3.15/25 dev eth0
ip_addr_peer|ip addr add 10.0.5.1 peer 10.0.5.2 dev eth0
ip_a_after|ip -4 addr show dev eth0
ip_addr_del_peer|ip addr del 10.0.5.1 peer 10.0.5.2 dev eth0
ip_addr_del4|ip addr del 10.0.4.15/24 dev eth0
ip_arp_off|ip link set eth0 arp off
ip_link_arp|ip link show eth0
ip_arp_on|ip link set eth0 arp on
ip_link_arp2|ip link show eth0
ip_add_netdev|ip link add eth5 type netdev device nosuch.device unit 0
ip_add_mni|ip link add eth6 type mni device nosuch.mni unit 0
ip_route_default|ip route add default via 10.0.2.4 metric 50
ip_route_change|ip route change default via 10.0.2.5 metric 50
ip_route_append|ip route append 192.168.60.0/24 via 10.0.2.2
ip_route_append2|ip route append 192.168.60.0/24 via 10.0.2.4
ip_r_after|ip route show
ip_route_cache|ip route show cache
ip_route_flush|ip route flush 192.168.60.0/24
ip_route_del_def|ip route del default via 10.0.2.5 metric 50
ip_r_after2|ip route show
ip6_route_add|ip -6 route add 2001:db8:77::/48 via fe80::1 dev eth0
ip6_route_del|ip -6 route del 2001:db8:77::/48
ip6_r|ip -6 route show
ip_neigh_add|ip neigh add 10.0.2.40 lladdr 52:55:0a:00:02:40 dev eth0
ip_neigh_replace|ip neigh replace 10.0.2.40 lladdr 52:55:0a:00:02:41 dev eth0
ip_neigh_add2|ip neigh add 10.0.2.41 lladdr 52:55:0a:00:02:42 dev eth0
ip_n1|ip neigh show dev eth0
ip_neigh_del|ip neigh del 10.0.2.40 dev eth0
ip_n2|ip neigh show dev eth0
ip_neigh_flush|ip neigh flush dev eth0
ip_n3|ip neigh show dev eth0
ip_dns_search|ip dns search test.lan example.org
ip_dns_show|ip dns show
ip_dns_flush|ip dns flush
ip_dns_back|ip dns add 10.0.2.3
ip_dns_after|ip dns show
ip_dhcp_start|ip dhcp start dev eth0
ip_dhcp_show|ip dhcp show dev eth0
ip_dhcp_renew|ip dhcp renew dev eth0
ip_dhcp_stop|ip dhcp stop dev eth0
ip_dhcp_show2|ip dhcp show dev eth0
ip_a_dhcp|ip -4 addr show dev eth0
ip_addr_flush|ip addr flush dev eth0
ip_a_flushed|ip -4 addr show dev eth0
ip_addr_back|ip addr add 10.0.2.15/24 dev eth0
ip_route_back|ip route replace default via 10.0.2.2
ifc_addr|ifconfig eth0 10.0.2.16 netmask 255.255.255.0 broadcast 10.0.2.255
ifc_show|ifconfig eth0
ifc_alias|ifconfig eth0 alias 10.0.7.15/24
ifc_colon|ifconfig eth0:2 10.0.8.15/24
ifc_show2|ifconfig eth0
ifc_unalias|ifconfig eth0 -alias 10.0.7.15
ifc_del|ifconfig eth0 del 10.0.8.15
ifc_metric|ifconfig eth0 metric 3
ifc_promisc|ifconfig eth0 promisc allmulti -arp
ifc_flags|ifconfig eth0
ifc_unpromisc|ifconfig eth0 -promisc -allmulti arp
ifc_flags2|ifconfig eth0
ifc_down|ifconfig eth0 down
ifc_flags_down|ifconfig eth0
ifc_up|ifconfig eth0 up
ifc_ptp|ifconfig eth0 10.0.9.1 pointopoint 10.0.9.2
ifc_ptp_show|ifconfig eth0
ifc_ptp_del|ifconfig eth0 -alias 10.0.9.1
ifc_back|ifconfig eth0 10.0.2.15 netmask 255.255.255.0
ifc_route_back|ip route replace default via 10.0.2.2
route_v|route -v
route_e|route -e
route_ee|route -ee
route_N|route -N
route_C|route -C
route_add_def|route add default gw 10.0.2.4 metric 30
route_add_bits|route add -net 172.20.0.0/16 gw 10.0.2.2 metric 7 dev eth0
route_add_reject|route add -net 172.21.0.0/16 reject
route_n1|route -n
route_del_def|route del default gw 10.0.2.4
route_del_bits|route del -net 172.20.0.0/16 gw 10.0.2.2 dev eth0
route_del_reject|route del -net 172.21.0.0/16
route_n2|route -n
arp_temp|arp -s 10.0.2.50 52:55:0a:00:02:50 temp
arp_perm|arp -s 10.0.2.51 52:55:0a:00:02:51
arp_a|arp -a
arp_host|arp -n 10.0.2.50
arp_i|arp -n -i eth0
arp_i_lo|arp -n -i lo0
arp_v|arp -v -n
arp_vd|arp -v -d 10.0.2.50
arp_d51|arp -d 10.0.2.51
BG|nc -d -l 7790
BG|nc -d -w 30 127.0.0.1 7790
ns_e|netstat -e -n -t
ns_ee|netstat -ee -n -t
ns_o|netstat -o -n -t
ns_M|netstat -M
ns_u|netstat -u -n
ns_w|netstat -w -n
ns_v|netstat -v -n -t
ns_ver|netstat -V
ns_N|netstat -N -rn
ns_cache|netstat -rC
ns_F|netstat -F
ns_ie|netstat -ie
ns_su|netstat -s -u
ns_sw|netstat -s -w
ns_g4|netstat -g -4
ns_g6|netstat -g -6
ns_long|netstat --route --numeric
BG|tbreak 4 C netstat
ns_c|netstat -c -i
ping_n|ping -n -c 1 testhost
ping_4|ping -4 -c 1 localhost
ping_timeout|ping 10.0.2.9 COUNT=1 TIMEOUT=1500
ping_quiet|ping 127.0.0.1 COUNT=3 INTERVAL=100 QUIET
BG|tbreak 4 C ping
ping_forever|ping -c 0 -i 0.5 127.0.0.1
tr_f|traceroute -n -f 2 -m 3 -q 1 -w 1 8.8.8.8
tr_p|traceroute -n -p 34000 -q 1 127.0.0.1
tr_4|traceroute -4 -n -q 1 127.0.0.1 120
tr_bad_first|traceroute -f 9 -m 3 127.0.0.1
host_W|host -W 1 nosuch.test.lan
host_ptr|host -t PTR 127.0.0.5
host_types|host -W 1 -t MX test.lan
host_ns|host -W 1 -t NS test.lan
host_soa|host -W 1 -t SOA test.lan
host_txt|host -W 1 -t TXT test.lan
host_cname|host -W 1 -t CNAME www.test.lan
host_any|host -W 1 -t ANY test.lan
host_badtype|host -t BOGUS test.lan
hn_s|hostname -s
hn_d|hostname -d
hn_i|hostname -i
hn_set|hostname newname
hn_after|hostname
hn_f2|hostname -f
hn_back|hostname aros-test
hn_bad|hostname -x
sc_q|sysctl -q -w net.inet.ip.ttl=60
sc_q_show|sysctl net.inet.ip.ttl
sc_back|sysctl -q net.inet.ip.ttl=64
sc_A|sysctl -A
sc_all|sysctl --all
sc_prefix|sysctl net.inet.ip
sc_h|sysctl -h
BG|nc -l -p 7791 <DH0:S/riptide.conf
nc_4|nc -4 -d -w 3 127.0.0.1 7791
BG|nc -l -p 7792 <DH0:S/riptide.conf
nc_T|nc -T 7 -d -w 3 127.0.0.1 7792
BG|nc -l -p 7793 <DH0:S/riptide.conf
nc_I|nc -I 127.0.0.1 -d -w 3 127.0.0.1 7793
nc_L|nc -L -d -w 3 127.0.0.1 7794
nc_h|nc -h
nc_help|nc --help
ftp_help|ftp --help
rtdiag_help|rtdiag --help
rtdiag_t|rtdiag -o DH0:T/rd1 -t 2
rtdiag_i|rtdiag -o DH0:T/rd2 -i lo0 -s 64 -v ping -c 1 127.0.0.1
BG|tbreak 2 C rtdiag
rtdiag_brk|rtdiag -o DH0:T/rd3 -t 60
pol_lf|Riptide POLICY logfile DH0:out/policy.log size=4 keep=1
pol_zone|Riptide ZONE Net eth0 log=all
pol_rule|Riptide POLICY ipv4 out deny name=Nope address=10.0.2.99 proto=tcp
pol_nc|nc -d -w 2 10.0.2.99 80
pol_wait|ping -c 12 127.0.0.1
pol_show|Riptide POLICY
pol_log|Riptide POLICY LOG
pol_lf_off|Riptide POLICY logfile off
pol_flush|Riptide POLICY FLUSH
rt_status|Riptide STATUS
CMDS
{
	echo "FailAt 30"
	echo 'DH0:C/rtcheck START="DH0:C/Riptide >DH0:riptide.log CONFIG=DH0:S/riptide.conf" NOCHECK >DH0:out/start'
	while IFS='|' read -r name cmd; do
		[ -n "$name" ] || continue
		if [ "$name" = BG ]; then
			echo "DH0:C/rtcheck START=\"DH0:C/$cmd\" NOCHECK >NIL:"
			echo "DH0:C/hostname >NIL:"
			continue
		fi
		case $cmd in list*) echo "$cmd >DH0:out/$name";; *) echo "DH0:C/$cmd >DH0:out/$name";; esac
		echo "DH0:C/Riptide STATUS >NIL:"
	done < "$work/cmds"
	echo "DH0:C/Riptide STATUS >DH0:out/status"
	echo "DH0:C/hostname >DH0:out/zz_done"
} > "$dh0/S/Startup-Sequence"
cat > "$work/test.fs-uae" <<CFG
[fs-uae]
amiga_model = A1200
# 2 MB chip RAM alone is too tight for two copies of Riptide (resident + STATUS)
fast_memory = 8192
hard_drive_0 = $dh0
hard_drive_0_label = DH0
sound_card = none
floppy_drive_count = 0
automatic_input_grab = 0
video_sync = off
uae_sana2 = true
network_card = a2065
CFG
xpid=
if [ -z "${DISPLAY:-}" ]; then
	command -v Xvfb >/dev/null 2>&1 || { echo "SKIP: no DISPLAY and no Xvfb"; exit 0; }
	Xvfb :97 -screen 0 1024x768x24 >/dev/null 2>&1 &
	xpid=$!
	DISPLAY=:97
	export DISPLAY
	sleep 1
fi
SDL_AUDIODRIVER=dummy fs-uae "$work/test.fs-uae" >"$work/fs-uae.log" 2>&1 &
upid=$!
t=0
while [ $t -lt "$TIMEOUT" ]; do
	[ -s "$dh0/out/zz_done" ] && { sleep 1; break; }
	kill -0 $upid 2>/dev/null || break
	sleep 1
	t=$((t + 1))
done
kill $upid 2>/dev/null
wait $upid 2>/dev/null
[ -n "$xpid" ] && kill "$xpid" 2>/dev/null
for f in "$dh0"/out/*; do
	tr -d '\r' < "$f" > "$f.tmp" && mv "$f.tmp" "$f"
done

fails=0
out() { cat "$dh0/out/$1" 2>/dev/null; }
# expect NAME REGEX...: every extended regex must match some line of the output
expect() {
	n=$1; shift
	for re in "$@"; do
		if ! out "$n" | grep -Eq -- "$re"; then
			echo "FAIL $n: no line matches /$re/"
			echo "----- $n:"; out "$n" | sed 's/^/  | /'
			fails=$((fails + 1))
		fi
	done
}
# reject NAME REGEX: no line may match
reject() {
	n=$1; shift
	for re in "$@"; do
		if out "$n" | grep -Eq -- "$re"; then
			echo "FAIL $n: unexpected /$re/"; out "$n" | sed 's/^/  | /'
			fails=$((fails + 1))
		fi
	done
}


expect start 'stack ready'
# ---- Riptide's own verbs
for f in $(ls "$dh0/out" | grep '^rt_' | grep -v '\.uaem$'); do
	# every answer ends its line: the Shell prompt goes on the next one
	[ -s "$dh0/out/$f" ] && [ "$(tail -c 1 "$dh0/out/$f" | od -An -c | tr -d ' ')" != '\n' ] &&
		{ echo "FAIL $f: no line end after the answer"; fails=$((fails + 1)); }
done
expect rt_help '^Riptide NTP' '^Riptide BACKGROUND' '^Riptide DEBUG'
expect rt_ntp '^NTP: off\.'
expect rt_ntp_server '^NTP: 2 servers, first sync in 2 s$'   # SERVER is not a server
expect rt_ntp_interval '^NTP: interval 7200 s$'
expect rt_ntp_step '^NTP: step 250 ms$'
expect rt_ntp_batt_off 'battclock off'
expect rt_ntp_on '^NTP: on'
expect rt_ntp2 'not synchronised yet'
expect rt_ntp_off '^NTP: off$'
expect rt_ntp_batt_on 'battclock on'
expect rt_ntp3 '^NTP: off\.'
expect rt_mdns_st '^mDNS: off$'
expect rt_mdns_st2 '^mDNS: aros-test\.local, responding on eth0'
expect rt_tz '^timezone \+02:30$'
expect rt_tz_show '^timezone \+02:30$'
expect rt_tz_neg '^timezone -05:00$'
expect rt_tz_show2 '\(from the system\)'
expect rt_tz_bad '^usage: timezone'
expect rt_dns '^EDNS0 1232 bytes, TCP fallback on'
expect rt_dns2 '^EDNS0 off, TCP fallback off' 'negative \(up to 60 s\), 0 failed \(up to 15 s\)'
expect rt_dns3 '^EDNS0 1232 bytes, TCP fallback on' 'up to 60 s'
expect rt_bg_ports '^background '
expect rt_bg_show 'mode recv, programs -, ports 8080,8081, local ports 2121; LEDBAT target 80 ms'
expect rt_bg_bad '^usage: background'
expect rt_bg_show2 'programs -, ports -, local ports -'   # CLEAR: the rules, not the mode
expect rt_ctrlf_brk '^tbreak: 1$'
# Ctrl-F: the status in Riptide's own window (its log)
grep -q 'host aros-test, 0 library users' "$dh0/riptide.log" ||
	{ echo "FAIL rt_ctrlf: no status after Ctrl-F"; fails=$((fails + 1)); }
# ---- ip
expect ip_V "^ip utility, Riptide $(sed -n 's/.*RIPTIDE_VERSION_STRING "\(.*\)"/\1/p' include/rt/rt_version.h)\$"
expect ip_4a 'inet 10\.0\.2\.15/24' ; reject ip_4a 'inet6'
expect ip_f6a 'inet6 fe80::' ; reject ip_f6a 'inet 10\.'
expect ip_a_after 'inet 10\.0\.2\.15/24 brd 10\.0\.2\.255 scope global eth0' \
	'inet 10\.0\.3\.15/25 brd 10\.0\.3\.127 scope global secondary' \
	'inet 10\.0\.4\.15/24 brd 10\.0\.4\.127 scope global secondary' 'inet 10\.0\.5\.1/32'
reject ip_a_after '10\.0\.3\.15/24'
expect ip_link_arp 'NOARP'; reject ip_link_arp2 'NOARP'
expect ip_add_netdev 'cannot open nosuch\.device'
expect ip_add_mni 'cannot open MNI driver nosuch\.mni'
for f in ip_addr_add ip_addr_add_brd ip_addr_replace ip_addr_peer ip_addr_del_peer ip_addr_del4 \
         ip_route_default ip_route_change ip_route_append ip_route_append2 ip_route_flush ip_route_del_def \
         ip6_route_add ip6_route_del ip_neigh_add ip_neigh_replace ip_neigh_del ip_neigh_flush; do
	reject $f '.'
done
expect ip_r_after 'default via 10\.0\.2\.5 dev eth0 .*metric 50' '192\.168\.60\.0/24 via 10\.0\.2\.2' \
	'192\.168\.60\.0/24 via 10\.0\.2\.4'
reject ip_r_after2 'metric 50' '192\.168\.60\.'
expect ip_r_after2 'default via 10\.0\.2\.2 dev eth0'
reject ip6_r '2001:db8:77::'
expect ip_n1 '10\.0\.2\.40 dev eth0 lladdr 52:55:0a:00:02:41 PERMANENT' '10\.0\.2\.41 dev eth0 lladdr 52:55:0a:00:02:42'
reject ip_n2 '10\.0\.2\.40 '; expect ip_n2 '10\.0\.2\.41 '
reject ip_n3 '10\.0\.2\.4[01] '
expect ip_dns_show '^search test\.lan example\.org'
expect ip_dns_after '^nameserver 10\.0\.2\.3'
expect ip_dhcp_show '^eth0: (selecting|requesting|bound)'
expect ip_dhcp_show2 '^eth0: none'
reject ip_a_flushed 'inet '
# ---- ifconfig
expect ifc_show 'inet 10\.0\.2\.16  netmask 255\.255\.255\.0  broadcast 10\.0\.2\.255'
expect ifc_show2 'inet 10\.0\.7\.15  netmask 255\.255\.255\.0 .*\(alias\)' 'inet 10\.0\.8\.15 .*\(alias\)'
expect ifc_flags 'NOARP,PROMISC,ALLMULTI'
reject ifc_flags2 'NOARP|PROMISC|ALLMULTI'
reject ifc_flags_down 'UP,'
expect ifc_ptp 'SIOCSIFDSTADDR'   # an Ethernet card has no peer address
expect ifc_ptp_show 'inet 10\.0\.9\.1 '
# ---- route
expect route_v '^default +10\.0\.2\.2 .*UG +0 '
expect route_v '^10\.0\.2\.0 .*U +3 '      # ifconfig eth0 metric 3
expect route_e 'MSS Window +irtt'
expect route_n1 '^0\.0\.0\.0 +10\.0\.2\.4 .*UG +30 ' '^172\.20\.0\.0 +10\.0\.2\.2 +255\.255\.0\.0 +UG +7 ' \
	'^172\.21\.0\.0 .*U! '
reject route_n2 '10\.0\.2\.4|172\.2[01]'
expect route_N '^Kernel IP routing table'
expect route_C '^Kernel IP routing cache|^Kernel IP routing table'
# ---- arp
expect arp_a '\(10\.0\.2\.50\) at 52:55:0a:00:02:50 \[ether\] on eth0' \
	'\(10\.0\.2\.51\) at 52:55:0a:00:02:51 \[ether\] PERM on eth0'
reject arp_a '10\.0\.2\.50.*PERM'
expect arp_host '^10\.0\.2\.50 +ether +52:55:0a:00:02:50 +C +eth0'
expect arp_i '^10\.0\.2\.51 .*CM'
reject arp_i_lo '^10\.'
# ---- netstat
expect ns_e 'RTT\(ms\) Cwnd Retrans' '127\.0\.0\.1:7790 +127\.0\.0\.1:[0-9]+ +ESTABLISHED'
expect ns_o 'ESTABLISHED'
expect ns_M 'invalid option'; reject ns_M '-M'
expect ns_u '^Proto'; reject ns_u '^tcp'
expect ns_ver "^netstat \(Riptide\) $(sed -n 's/.*RIPTIDE_VERSION_STRING "\(.*\)"/\1/p' include/rt/rt_version.h)\$"
expect ns_N '^0\.0\.0\.0 +10\.0\.2\.2'
expect ns_cache '^Kernel'
expect ns_F '^Proto'
expect ns_ie '^eth0 +1500'
expect ns_su '^Udp:' 'packets received'; reject ns_su '^Tcp:'
expect ns_sw '^Ip:' '^Icmp:'; reject ns_sw '^Tcp:|^Udp:'
expect ns_g4 '224\.0\.0\.1'; reject ns_g4 'ff02'
expect ns_g6 'ff02::1'; reject ns_g6 '224\.'
expect ns_long '^Kernel IP routing table' '^0\.0\.0\.0 '
# netstat -c until Ctrl-C: two tables or more
[ "$(out ns_c | grep -c '^Kernel Interface table')" -ge 2 ] ||
	{ echo "FAIL ns_c: netstat -c did not repeat"; fails=$((fails + 1)); }
# ---- ping, traceroute
expect ping_n '^64 bytes from 127\.0\.0\.5: icmp_seq=1'
expect ping_4 '^64 bytes from 127\.0\.0\.1'
expect ping_timeout '1 packets transmitted, 0 received, 100% packet loss, time 1[45][0-9][0-9]ms'
expect ping_quiet '3 packets transmitted, 3 received'; reject ping_quiet '^64 bytes'
[ "$(out ping_forever | grep -c '^64 bytes')" -ge 3 ] ||
	{ echo "FAIL ping_forever: ping -c 0 stopped early"; fails=$((fails + 1)); }
expect tr_f '^ 2  \*' '^ 3  \*'; reject tr_f '^ 1 '
expect tr_p '^ 1  127\.0\.0\.1 '
expect tr_4 '120 byte packets' '^ 1  127\.0\.0\.1 '
expect tr_bad_first 'first hop out of range'
# ---- host: the types are taken (no DNS server answers in this emulator)
expect host_W 'not found|timed out|no servers could be reached'
for f in host_ptr host_types host_ns host_soa host_txt host_cname host_any; do
	reject $f 'invalid type|no name servers configured'
done
expect host_badtype 'invalid type: BOGUS'
# ---- hostname, sysctl
expect hn_s '^aros-test$'; expect hn_d '^test\.lan$'; expect hn_i '10\.0\.2\.15'
expect hn_after '^newname$'; expect hn_f2 '^newname\.test\.lan$'
expect hn_bad 'invalid option'
reject sc_q '.'; expect sc_q_show '= 60$'; reject sc_back '.'
expect sc_A '^kern\.hostname = ' '^net\.inet\.tcp\.'
expect sc_all '^kern\.hostname = '
expect sc_prefix '^net\.inet\.ip\.ttl = 64$'; reject sc_prefix '^kern\.|^net\.inet\.tcp\.'
expect sc_h '^Usage:'
# ---- nc: the file came through each way
for f in nc_4 nc_T nc_I; do expect $f '^interface eth0 device=uaenet\.device'; done
expect nc_L 'Connection refused'
# the security policy's log in a file: written by the stack's process
# through dos.library, an entry once its 10 s for repeats are over
expect pol_show '^zone Net eth0 log=all' 'log file DH0:out/policy\.log \(rotated at 4 KB, 1 kept\)' 'name="Nope"'
expect pol_log 'deny out "Nope" nc TCP -> 10\.0\.2\.99:80'
if ! grep -Eq 'action=deny dir=out rule="Nope" family=ipv4 proto=TCP src=- dst=10\.0\.2\.99 dport=80 if=eth0 zone=Net program=nc count=1$' "$dh0/out/policy.log" 2>/dev/null; then
	echo "FAIL policy.log: no key=value line for the denied nc"
	sed 's/^/  | /' "$dh0/out/policy.log" 2>/dev/null
	fails=$((fails + 1))
fi
expect nc_h '^usage: nc'
expect nc_help '^usage: nc'
expect ftp_help '[Uu]sage: ftp'
expect rtdiag_help '[Uu]sage: rtdiag'
# ---- rtdiag
expect rtdiag_t 'recording for 2 seconds' 'report\.txt' 'Send these files'
expect rtdiag_i 'running "ping -c 1 127\.0\.0\.1"' '^64 bytes from 127\.0\.0\.1' 'capture\.pcap'
for d in rd1 rd2 rd3; do
	for f in report.txt capture.pcap debug.txt; do
		[ -e "$dh0/T/$d/$f" ] || { echo "FAIL rtdiag: no $d/$f"; fails=$((fails + 1)); }
	done
done
# -i lo0: the ping in the capture (pcap header 24 bytes, then packets)
[ "$(stat -c %s "$dh0/T/rd2/capture.pcap" 2>/dev/null || echo 0)" -gt 100 ] ||
	{ echo "FAIL rtdiag -i: empty capture"; fails=$((fails + 1)); }
grep -q '^command: ping -c 1 127\.0\.0\.1' "$dh0/T/rd2/report.txt" 2>/dev/null ||
	{ echo "FAIL rtdiag: report without the command"; fails=$((fails + 1)); }
expect rtdiag_brk 'recording for 60 seconds' 'Send these files'
# stopped by Ctrl-C well before its 60 seconds
out rtdiag_brk | grep -Eq '^rtdiag: [0-9]\.[0-9]+ seconds' ||
	{ echo "FAIL rtdiag: Ctrl-C did not stop it"; fails=$((fails + 1)); }

echo "---- work dir $work (outputs in $dh0/out)"
if [ ! -s "$dh0/out/zz_done" ]; then
	echo "run_fsuae_cli: did not finish (timeout ${TIMEOUT}s)"
	tail -5 "$dh0/riptide.log" 2>/dev/null
	fails=$((fails + 1))
fi
if [ $fails -eq 0 ]; then
	echo "run_fsuae_cli: PASSED"
	exit 0
fi
echo "run_fsuae_cli: FAILED ($fails)"
exit 1
