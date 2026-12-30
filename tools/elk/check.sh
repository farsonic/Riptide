#!/bin/sh
# Riptide - end-to-end check of the ELK containers: the stack (tools/elk/
# feed.c, Riptide's own code on the PC) sends its firewall log to the
# running Logstash for a while, then Elasticsearch is asked whether every
# field arrived, enriched and with the right type. Run by "make elk-check"
# after "make elk-up"; FEED is the feed program, SECS how long it runs.
#   sh tools/elk/check.sh build/host/elk_feed [SECS]
# SPDX-License-Identifier: GPL-2.0-only
set -e
FEED=${1:-build/host/elk_feed}
SECS=${2:-90}
ES=${ES:-http://localhost:9200}
# Logstash's pipeline must be running (a pipeline that does not compile
# stops Logstash; its log says where)
i=0
until curl -sf http://localhost:9600/_node/pipelines/main >/dev/null; do
	i=$((i + 1))
	if [ $i -ge 30 ]; then
		echo "FAIL Logstash's pipeline is not running: docker logs elk-logstash-1" >&2
		exit 1
	fi
	sleep 5
done
start=$(date -u +%Y-%m-%dT%H:%M:%SZ)
"$FEED" "$SECS" 5514 >/dev/null
sleep 10   # Logstash's batch and Elasticsearch's refresh
python3 - "$ES" "$start" <<'PY'
import json, sys, urllib.request
es, start = sys.argv[1], sys.argv[2]
def q(body, path="/riptide-*/_search"):
    data = json.dumps(body).encode() if body else None   # the mapping: a GET
    r = urllib.request.Request(es + path, data=data, headers={"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r))
since = {"range": {"@timestamp": {"gte": start}}}
def count(*must):
    return q({"size": 0, "track_total_hits": True, "query": {"bool": {"filter": [since] + list(must)}}})["hits"]["total"]["value"]
def exists(f): return {"exists": {"field": f}}
def term(f, v): return {"term": {f: v}}
checks = [
    ("documents", count()),
    ("session start", count(term("event.action", "start"))),
    ("session end", count(term("event.action", "end"))),
    ("interim", count(term("event.action", "interim"))),
    ("fw_action permit", count(term("riptide.verdict.keyword", "permit"))),
    ("fw_action drop (probes)", count(term("riptide.verdict.keyword", "drop"))),
    ("fw_action deny (outbound)", count(term("riptide.verdict.keyword", "deny"))),
    ("fw_action reject (RDP)", count(term("riptide.verdict.keyword", "reject"))),
    ("state established", count(term("riptide.state.keyword", "established"))),
    ("state closed", count(term("riptide.state.keyword", "closed"))),
    ("state open (UDP)", count(term("riptide.state.keyword", "open"))),
    ("TCP flags", count(exists("riptide.tcp_flags_sent"), exists("riptide.tcp_flag_names_received"))),
    ("SYN and ACK counts", count(exists("riptide.syn_sent"), exists("riptide.ack_received"))),
    ("RTT", count(exists("riptide.rtt_us"))),
    ("interface", count(exists("riptide.if"))),
    ("VLAN", count(exists("network.vlan.id"))),
    ("DSCP", count(exists("riptide.dscp_sent"), exists("riptide.dscp_received"))),
    ("zones", count(exists("observer.ingress.zone"), exists("observer.egress.zone"))),
    ("session id", count(exists("riptide.session_id"))),
    ("host name", count(exists("destination.domain"))),
    ("country", count(exists("riptide.remote_country_name"))),
    ("AS", count(exists("riptide.remote_as"), exists("riptide.remote_as_org"))),
    ("location", count(exists("destination.geo.location"))),
    ("Community ID", count(exists("network.community_id"))),
    ("ECS 5-tuple", count(exists("source.ip"), exists("destination.ip"), exists("destination.port"), exists("network.transport"))),
    ("totals", count(exists("network.bytes"), exists("source.bytes"))),
    ("DNS via resolver", count(term("event.action", "dns"), term("riptide.resolver.keyword", "riptide"), exists("dns.resolved_ip"))),
    ("DNS own query", count(term("event.action", "dns"), exists("riptide.session_id"), exists("dns.question.name"))),
    ("DNS NXDOMAIN", count(term("dns.response_code", "NXDOMAIN"))),
    ("DNS response time", count(term("event.action", "dns"), exists("riptide.response_ms"))),
    ("TLS server name", count(exists("tls.client.server_name"), term("network.protocol", "tls"))),
    ("No DNS lookup", count(term("riptide.no_dns", True), term("event.action", "start"))),
    ("DNS server not flagged", count(term("riptide.no_dns", False), term("riptide.dport", 53))),
]
m = q(None, "/riptide-*/_mapping/field/destination.ip,destination.geo.location,network.bytes,dns.resolved_ip")
types = {f: v["mapping"][f.split(".")[-1]]["type"] for idx in m.values() for f, v in idx["mappings"].items()}
bad = 0
for name, n in checks:
    print("%-4s %-26s %d" % ("ok" if n else "FAIL", name, n))
    bad += not n
for f, want in [("destination.ip", "ip"), ("destination.geo.location", "geo_point"), ("network.bytes", "long"), ("dns.resolved_ip", "ip")]:
    ok = types.get(f) == want
    print("%-4s %-26s %s" % ("ok" if ok else "FAIL", f, types.get(f)))
    bad += not ok
print("%d failures" % bad)
sys.exit(1 if bad else 0)
PY
