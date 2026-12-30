# Riptide's firewall log in ELK

A local Elasticsearch, Logstash and Kibana for watching what Riptide's
firewall does: every session's start, interim and end with its bytes
each way, and everything the policy blocked. It's for a PC on your own
network, so security is off; don't put it on the Internet.

## Start it

You need Docker with Compose and about 3 GB of memory.

```
cd tools/elk
docker compose up -d
python3 kibana-setup.py        # once Kibana answers (a minute or so)
```

Then on the Amiga, with the PC's address:

```
Riptide POLICY SYSLOG 192.168.1.10:5514
```

or `policy syslog 192.168.1.10:5514` in the configuration file, or the
Firewall's Log page in RiptidePrefs. Logstash listens on 5514 (UDP and
TCP). Only rules (or zones) with `log=all` log their sessions; the
others log what they refuse.

Open <http://localhost:5601/app/dashboards#/view/rt-dashboard>: sessions
by app, why they ended, zone to zone, bytes received and sent by app
over time, the top destinations by bytes, what was blocked, and the
session log itself. Discover has every field as `riptide.*`.

## What's in it

- `docker-compose.yml`: the three, 8.17, on the host's network.
- `logstash.conf`: splits the RFC 5424 header and the `key=value` message
  into fields, and makes the counters numbers.
- `kibana-setup.py`: the data view `riptide-*`, the charts and the
  dashboard (it can be run again).
- `feed.c`: Riptide's stack running on the PC with two fake networks
  and fake peers, making web, DNS, NTP, game, SSH and web-server traffic
  plus port probes, its log going to Logstash. Handy for trying the
  dashboard without an Amiga:

  ```
  make -s build/host/libriptide.a
  cc -O2 -Wno-unused-variable -Iinclude -Itests -o build/host/elk_feed tools/elk/feed.c build/host/libriptide.a -lpthread -lm
  build/host/elk_feed 600         # 10 minutes of traffic
  ```

  (With `make SAN=1` the library needs `-fsanitize=address,undefined`
  on that line too.)

`docker compose down -v` stops it and throws the data away.
