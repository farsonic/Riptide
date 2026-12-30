#!/usr/bin/env python3
# Riptide - a Kibana dashboard for Riptide's firewall log: the data view
# riptide-*, the session log as a saved search, and charts of sessions by
# app, bytes each way over time, zone to zone, top destinations, end
# reasons and what the policy stopped. Run it once Kibana is up:
#   python3 tools/elk/setup/kibana-setup.py [http://localhost:5601 [http://localhost:9200]]
# It also gives Elasticsearch an index template, so addresses are IPs and
# locations geo points (for the map). Indexes made before it keep their
# old types: delete them (or wait for tomorrow's) to see the map.
# SPDX-License-Identifier: GPL-2.0-only
import json, sys, urllib.request

KIBANA = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:5601"
ES = sys.argv[2] if len(sys.argv) > 2 else "http://localhost:9200"
DV = "riptide-dv"

GEO = {"properties": {"location": {"type": "geo_point"}, "country_iso_code": {"type": "keyword"},
                      "country_name": {"type": "keyword"}, "city_name": {"type": "keyword"},
                      "region_name": {"type": "keyword"}, "continent_code": {"type": "keyword"}}}
AS = {"properties": {"number": {"type": "long"},
                     "organization": {"properties": {"name": {"type": "keyword"}}}}}
SIDE = {"properties": {"ip": {"type": "ip"}, "port": {"type": "long"}, "domain": {"type": "keyword"},
                       "bytes": {"type": "long"}, "packets": {"type": "long"}, "geo": GEO, "as": AS}}
template = {
    "index_patterns": ["riptide-*"],
    "template": {"mappings": {
        "dynamic_templates": [{"strings": {"match_mapping_type": "string",
                                           "mapping": {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 256}}}}}],
        "properties": {
            "source": SIDE, "destination": SIDE,
            "network": {"properties": {"bytes": {"type": "long"}, "packets": {"type": "long"},
                                       "community_id": {"type": "keyword"}, "direction": {"type": "keyword"},
                                       "transport": {"type": "keyword"}, "type": {"type": "keyword"},
                                       "application": {"type": "keyword"}, "protocol": {"type": "keyword"}}},
            "dns": {"properties": {"type": {"type": "keyword"}, "response_code": {"type": "keyword"},
                                   "resolved_ip": {"type": "ip"},
                                   "question": {"properties": {"name": {"type": "keyword"},
                                                               "type": {"type": "keyword"}}}}},
            "tls": {"properties": {"client": {"properties": {"server_name": {"type": "keyword"}}}}},
            "event": {"properties": {"action": {"type": "keyword"}, "outcome": {"type": "keyword"},
                                     "reason": {"type": "keyword"}, "duration": {"type": "long"},
                                     "kind": {"type": "keyword"}, "category": {"type": "keyword"},
                                     "type": {"type": "keyword"}}},
            "rule": {"properties": {"name": {"type": "keyword"}}},
            "process": {"properties": {"name": {"type": "keyword"}}},
            "related": {"properties": {"ip": {"type": "ip"}}},
            "riptide": {"properties": {"remote_ip": {"type": "ip"}, "remote_as": {"type": "long"}}},
        }}},
}
import time


def wait_for(url, what):
    """the setup container starts with the others: wait until it answers"""
    for _ in range(120):
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                body = r.read().decode()
                if what in body:
                    return
        except Exception:
            pass
        time.sleep(5)
    sys.exit("gave up waiting for " + url)


wait_for(ES + "/_cluster/health", '"status"')
wait_for(KIBANA + "/api/status", '"available"')
req = urllib.request.Request(ES + "/_index_template/riptide", data=json.dumps(template).encode(), method="PUT",
                             headers={"Content-Type": "application/json"})
print("index template:", json.load(urllib.request.urlopen(req)).get("acknowledged"))


def q(kql):
    return {"query": {"query": kql, "language": "kuery"}, "filter": [],
            "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}


def terms(i, field, size=10, schema="segment", label=None, missing=False):
    p = {"field": field, "size": size, "order": "desc", "orderBy": "1",
         "otherBucket": False, "missingBucket": missing, "missingBucketLabel": "-"}
    if label:
        p["customLabel"] = label
    return {"id": str(i), "enabled": True, "type": "terms", "schema": schema, "params": p}


def total(i, field, label):
    return {"id": str(i), "enabled": True, "type": "sum", "schema": "metric",
            "params": {"field": field, "customLabel": label}}


COUNT = {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}}


def vis(vid, title, vtype, aggs, kql, params=None):
    p = {"type": vtype, "addTooltip": True, "addLegend": True, "legendPosition": "right"}
    if vtype == "pie":
        p.update({"isDonut": True, "labels": {"show": True, "values": True, "last_level": True, "truncate": 100}})
    if vtype == "table":
        p.update({"perPage": 10, "showPartialRows": False, "showMetricsAtAllLevels": False,
                  "showTotal": False, "totalFunc": "sum", "percentageCol": ""})
    if params:
        p.update(params)
    return {"type": "visualization", "id": vid,
            "attributes": {"title": title, "description": "", "version": 1, "uiStateJSON": "{}",
                           "visState": json.dumps({"title": title, "type": vtype, "aggs": aggs, "params": p}),
                           "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(q(kql))}},
            "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                            "type": "index-pattern", "id": DV}]}


def histogram(i):
    return {"id": str(i), "enabled": True, "type": "date_histogram", "schema": "segment",
            "params": {"field": "@timestamp", "interval": "auto", "min_doc_count": 1,
                       "extended_bounds": {}}}


def area(title_axis):
    return {
        "grid": {"categoryLines": False},
        "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True,
                          "scale": {"type": "linear"}, "labels": {"show": True, "filter": True, "truncate": 100},
                          "title": {}}],
        "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left",
                       "show": True, "scale": {"type": "linear", "mode": "normal"},
                       "labels": {"show": True, "rotate": 0, "filter": False, "truncate": 100},
                       "title": {"text": title_axis}}],
        "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked",
                          "data": {"label": title_axis, "id": "1"}, "valueAxis": "ValueAxis-1",
                          "drawLinesBetweenPoints": True, "showCircles": True}],
        "times": [], "addTimeMarker": False, "thresholdLines": [], "labels": {},
    }


BYTES = '(riptide.event : "interim" or riptide.event : "end")'
objs = [
    {"type": "index-pattern", "id": DV,
     "attributes": {"title": "riptide-*", "name": "Riptide firewall", "timeFieldName": "@timestamp"}},
    vis("rt-sessions-app", "Sessions by app", "pie",
        [COUNT, terms(2, "riptide.app.keyword")], 'riptide.event : "start"'),
    vis("rt-bytes-in", "Bytes received by app", "histogram",
        [total(1, "riptide.bytes_received_delta", "bytes received"), histogram(2),
         terms(3, "riptide.app.keyword", 8, "group")], BYTES, area("bytes received")),
    vis("rt-bytes-out", "Bytes sent by app", "histogram",
        [total(1, "riptide.bytes_sent_delta", "bytes sent"), histogram(2),
         terms(3, "riptide.app.keyword", 8, "group")], BYTES, area("bytes sent")),
    vis("rt-zones", "Zone to zone", "table",
        [COUNT, terms(2, "riptide.src_zone.keyword", 10, "bucket", "from zone"),
         terms(3, "riptide.dst_zone.keyword", 10, "bucket", "to zone"),
         terms(4, "riptide.app.keyword", 10, "bucket", "app")], 'riptide.event : "start"'),
    vis("rt-top-dst", "Top destinations by bytes", "table",
        [total(1, "riptide.bytes_received_delta", "received"), total(5, "riptide.bytes_sent_delta", "sent"),
         terms(2, "riptide.dst.keyword", 10, "bucket", "destination"),
         terms(4, "destination.domain", 1, "bucket", "name", True),
         terms(3, "riptide.app.keyword", 3, "bucket", "app")], BYTES + ' and riptide.dir : "out"'),
    vis("rt-reasons", "Why sessions ended", "pie",
        [COUNT, terms(2, "riptide.reason.keyword")], 'riptide.event : "end"'),
    vis("rt-blocked", "Blocked", "table",
        [COUNT, terms(2, "riptide.src.keyword", 10, "bucket", "source"),
         terms(6, "riptide.remote_country_name.keyword", 1, "bucket", "country", True),
         terms(3, "riptide.dport", 5, "bucket", "port"),
         terms(4, "riptide.rule.keyword", 5, "bucket", "rule"),
         terms(5, "riptide.src_zone.keyword", 3, "bucket", "zone")], 'not riptide.action : "allow"'),
    vis("rt-countries", "Remote countries", "table",
        [COUNT, terms(2, "riptide.remote_country_name.keyword", 10, "bucket", "country"),
         total(3, "network.bytes", "bytes")], 'riptide.event : "end"'),
    vis("rt-as", "Remote AS organisations by bytes", "table",
        [total(1, "network.bytes", "bytes"), terms(2, "riptide.remote_as_org.keyword", 10, "bucket", "AS"),
         terms(3, "riptide.app.keyword", 3, "bucket", "app")], 'riptide.event : "end"'),
    vis("rt-dns", "DNS lookups", "table",
        [COUNT, terms(2, "dns.question.name", 10, "bucket", "name"),
         terms(3, "process.name", 3, "bucket", "program"),
         terms(4, "dns.response_code", 3, "bucket", "answer")], 'event.action : "dns"'),
    vis("rt-tls", "TLS server names by bytes", "table",
        [total(1, "network.bytes", "bytes"), terms(2, "tls.client.server_name", 10, "bucket", "server name"),
         terms(3, "process.name", 3, "bucket", "program")], 'event.action : "end" and tls.client.server_name : *'),
    vis("rt-nodns", "Connections without a DNS lookup", "table",
        [COUNT, terms(2, "riptide.dst.keyword", 10, "bucket", "destination"),
         terms(3, "riptide.dport", 5, "bucket", "port"),
         terms(4, "process.name", 3, "bucket", "program"),
         terms(5, "riptide.remote_as_org.keyword", 1, "bucket", "AS", True)],
        'riptide.no_dns : true and riptide.event : "start"'),
    vis("rt-blocked-country", "Blocked by country", "pie",
        [COUNT, terms(2, "riptide.remote_country_name.keyword", 10)], 'not riptide.action : "allow"'),
    {"type": "map", "id": "rt-map",
     "attributes": {"title": "Where the other ends are",
                    "mapStateJSON": json.dumps({"zoom": 1.2, "center": {"lon": 20, "lat": 25},
                                                "timeFilters": {"from": "now-1h", "to": "now"},
                                                "refreshConfig": {"isPaused": False, "interval": 30000},
                                                "query": {"query": "", "language": "kuery"}, "filters": [],
                                                "settings": {"autoFitToDataBounds": False}}),
                    "uiStateJSON": json.dumps({"isLayerTOCOpen": True, "openTOCDetails": []}),
                    "layerListJSON": json.dumps([
                        {"id": "base", "type": "EMS_VECTOR_TILE", "label": None, "visible": True, "alpha": 1,
                         "sourceDescriptor": {"type": "EMS_TMS", "isAutoSelect": True, "lightModeDefault": "road_map_desaturated"},
                         "style": {"type": "EMS_VECTOR_TILE", "color": ""}, "minZoom": 0, "maxZoom": 24,
                         "includeInFitToBounds": True},
                    ] + [
                        {"id": lid, "type": "GEOJSON_VECTOR", "label": label, "visible": True, "alpha": 0.85,
                         "minZoom": 0, "maxZoom": 24, "includeInFitToBounds": True,
                         "joins": [], "query": {"query": kql, "language": "kuery"},
                         "sourceDescriptor": {"type": "ES_GEO_GRID", "id": lid + "-src", "geoField": field,
                                              "requestType": "point", "resolution": "COARSE",
                                              "metrics": [{"type": "count"}], "applyGlobalQuery": True,
                                              "applyGlobalTime": True, "applyForceRefresh": True,
                                              "indexPatternRefName": "layer_%d_source_index_pattern" % n},
                         "style": {"type": "VECTOR", "isTimeAware": True, "properties": {
                             "icon": {"type": "STATIC", "options": {"value": "marker"}},
                             "fillColor": {"type": "STATIC", "options": {"color": color}},
                             "lineColor": {"type": "STATIC", "options": {"color": "#FFFFFF"}},
                             "lineWidth": {"type": "STATIC", "options": {"size": 1}},
                             "iconSize": {"type": "DYNAMIC", "options": {"minSize": 5, "maxSize": 22,
                                                                         "field": {"name": "doc_count", "origin": "source"},
                                                                         "fieldMetaOptions": {"isEnabled": True, "sigma": 3}}},
                             "iconOrientation": {"type": "STATIC", "options": {"orientation": 0}},
                             "labelText": {"type": "STATIC", "options": {"value": ""}},
                             "symbolizeAs": {"options": {"value": "circle"}}}}}
                        for n, (lid, label, field, kql, color) in enumerate([
                            ("out", "Sessions out (servers)", "destination.geo.location",
                             'riptide.event : "start" and riptide.dir : "out"', "#54B399"),
                            ("in", "Sessions in (clients)", "source.geo.location",
                             'riptide.event : "start" and riptide.dir : "in"', "#6092C0"),
                            ("blocked", "Blocked", "source.geo.location", 'not riptide.action : "allow"', "#E7664C")])
                    ])},
     "references": [{"name": "layer_%d_source_index_pattern" % n, "type": "index-pattern", "id": DV} for n in range(3)]},
    {"type": "search", "id": "rt-log",
     "attributes": {"title": "Riptide session log",
                    "columns": ["event.action", "riptide.session_id", "rule.name", "network.application",
                                "source.ip", "source.port", "destination.ip", "destination.port",
                                "destination.domain", "riptide.remote_country_name", "riptide.remote_as_org",
                                "process.name", "source.bytes", "destination.bytes", "riptide.duration",
                                "event.reason", "riptide.rtt_us", "tls.client.server_name", "dns.question.name",
                                "dns.response_code", "network.community_id"],
                    "sort": [["@timestamp", "desc"]],
                    "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(q(""))}},
     "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": DV}]},
]

layout = [("rt-sessions-app", "visualization", 0, 0, 16, 13), ("rt-reasons", "visualization", 16, 0, 16, 13),
          ("rt-zones", "visualization", 32, 0, 16, 13),
          ("rt-map", "map", 0, 13, 32, 22), ("rt-countries", "visualization", 32, 13, 16, 11),
          ("rt-blocked-country", "visualization", 32, 24, 16, 11),
          ("rt-bytes-in", "visualization", 0, 35, 24, 13), ("rt-bytes-out", "visualization", 24, 35, 24, 13),
          ("rt-top-dst", "visualization", 0, 48, 24, 15), ("rt-as", "visualization", 24, 48, 24, 15),
          ("rt-blocked", "visualization", 0, 63, 48, 13),
          ("rt-dns", "visualization", 0, 76, 24, 15), ("rt-tls", "visualization", 24, 76, 24, 15),
          ("rt-nodns", "visualization", 0, 91, 48, 13),
          ("rt-log", "search", 0, 104, 48, 22)]
panels, refs = [], []
for n, (oid, otype, x, y, w, h) in enumerate(layout):
    panels.append({"panelIndex": str(n), "gridData": {"x": x, "y": y, "w": w, "h": h, "i": str(n)},
                   "embeddableConfig": {}, "panelRefName": "panel_%d" % n, "version": "8.17.0"})
    refs.append({"name": "panel_%d" % n, "type": otype, "id": oid})
objs.append({"type": "dashboard", "id": "rt-dashboard",
             "attributes": {"title": "Riptide firewall", "description": "Sessions, bytes, zones and blocks",
                            "panelsJSON": json.dumps(panels), "timeRestore": True,
                            "timeFrom": "now-1h", "timeTo": "now", "refreshInterval": {"pause": False, "value": 30000},
                            "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
                            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})}},
             "references": refs})

body = "\n".join(json.dumps(o) for o in objs) + "\n"
boundary = "riptideboundary"
data = ("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"riptide.ndjson\"\r\n"
        "Content-Type: application/ndjson\r\n\r\n%s\r\n--%s--\r\n" % (boundary, body, boundary)).encode()
req = urllib.request.Request(KIBANA + "/api/saved_objects/_import?overwrite=true", data=data, method="POST",
                             headers={"kbn-xsrf": "riptide", "Content-Type": "multipart/form-data; boundary=" + boundary})
r = json.load(urllib.request.urlopen(req))
print("imported %d objects%s" % (r.get("successCount", 0), "" if r.get("success") else ": " + json.dumps(r.get("errors"))))
print("dashboard: %s/app/dashboards#/view/rt-dashboard" % KIBANA)
