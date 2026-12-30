# Riptide's firewall log in ELK

A local Elasticsearch, Logstash and Kibana for watching what Riptide's
firewall does: every session's start, interim and end with its bytes,
state and TCP flags, and everything the policy refused, with the country
and network (AS) of the other side. It's for a PC on your own network,
so security is off; don't put it on the Internet.

## Start it

You need Docker with Compose and about 3 GB of memory. From the top of
the Riptide tree:

```
make elk-up          # builds Riptide's two images, starts all four
make elk-down        # stops them (the data stays in the riptide-es volume)
```

Then on the Amiga, with the PC's address:

```
Riptide POLICY SYSLOG 192.168.1.10:5514
```

or `policy syslog 192.168.1.10:5514` in the configuration file, or the
Firewall's Log page in RiptidePrefs. Only rules (or zones) with
`log=all` log their sessions; the others log what they refuse.

Open <http://localhost:5601/app/dashboards#/view/rt-dashboard>, or
Discover for the entries themselves: every field is there as
`riptide.*` (what the Amiga sent) and under its ECS name.

## The containers

| Container | Image | What it does |
|-----------|-------|--------------|
| elasticsearch | Elastic's 8.17 | stores the entries (`riptide-YYYY.MM.DD`) |
| logstash | `riptide/logstash:VERSION` | syslog on 5514 (UDP and TCP) in, enriched entries out |
| kibana | Elastic's 8.17 | <http://localhost:5601> |
| setup | `riptide/elk-setup:VERSION` | runs once: index template, data view, charts, map, dashboard |

Riptide's two images are built from `logstash/` and `setup/` and tagged
with Riptide's version (and `latest`), so the pipeline and dashboard go
with the log format of the same release. When Riptide's log gains a
field, the pipeline, the dashboard and `check.sh` change in the same
commit, and `make elk-up` picks them up.

## What Logstash adds

- The `key=value` fields, numbers as numbers.
- Elastic Common Schema names: `source.*`, `destination.*` (ip, port,
  domain, bytes, packets), `network.*` (direction, transport, application,
  bytes, packets), `event.*` (action, outcome, reason, duration),
  `rule.name`, `process.name`, `observer.*` (zones, interface), so
  Kibana's Security and Maps apps understand them.
- Country, city, location and AS number and organisation of both sides,
  from the GeoLite2 databases Logstash ships with (CC BY-SA 4.0,
  MaxMind), and the far side's as `riptide.remote_*` for charts that
  don't care which way. Private addresses get none.
- The [Community ID](https://github.com/corelight/community-id-spec)
  (`network.community_id`), the same id Zeek, Suricata and Elastic
  Security give a flow, so Riptide's entries can be lined up with theirs.
- `riptide.verdict` (permit, reject, deny, drop, reset) and the TCP
  flags by name.
- DNS lookups as ECS `dns.question.name`, `dns.question.type`,
  `dns.response_code` and `dns.resolved_ip`, and the TLS server name as
  `tls.client.server_name`; the dashboard lists the names looked up and
  the TLS server names by bytes.

## Checking it

```
make elk-check       # SECS=90 by default
```

runs Riptide's stack on the PC (`feed.c`: two fake networks, fake
peers; web, DNS, NTP, game, SSH and web-server traffic, probes and a
blocked tracker; the remote addresses are made up) into the running
containers, then asks Elasticsearch whether every field arrived and
has the right type: each event and verdict, states, TCP flags, SYN and
ACK counts, RTT, zones, host names, country, AS, location, Community ID,
the ECS 5-tuple and totals, DNS lookups (through the resolver and a
program's own, NXDOMAIN, response times) and TLS server names. Run it after changing the log format, the
pipeline or the dashboard. `build/host/elk_feed 600` on its own makes
ten minutes of traffic to look at.
