#!/usr/bin/env python3
# Riptide - a Kibana dashboard for Riptide's firewall log: the data view
# riptide-*, the session log as a saved search, and charts of sessions by
# app, bytes each way over time, zone to zone, top destinations, end
# reasons and what the policy stopped. Run it once Kibana is up:
#   python3 tools/elk/kibana-setup.py [http://localhost:5601]
# SPDX-License-Identifier: GPL-2.0-only
import json, sys, urllib.request

KIBANA = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:5601"
DV = "riptide-dv"


def q(kql):
    return {"query": {"query": kql, "language": "kuery"}, "filter": [],
            "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"}


def terms(i, field, size=10, schema="segment", label=None):
    p = {"field": field, "size": size, "order": "desc", "orderBy": "1",
         "otherBucket": False, "missingBucket": False}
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
         terms(3, "riptide.app.keyword", 3, "bucket", "app")], BYTES + ' and riptide.dir : "out"'),
    vis("rt-reasons", "Why sessions ended", "pie",
        [COUNT, terms(2, "riptide.reason.keyword")], 'riptide.event : "end"'),
    vis("rt-blocked", "Blocked", "table",
        [COUNT, terms(2, "riptide.src.keyword", 10, "bucket", "source"),
         terms(3, "riptide.dport", 5, "bucket", "port"),
         terms(4, "riptide.rule.keyword", 5, "bucket", "rule"),
         terms(5, "riptide.src_zone.keyword", 3, "bucket", "zone")], 'not riptide.action : "allow"'),
    {"type": "search", "id": "rt-log",
     "attributes": {"title": "Riptide session log",
                    "columns": ["riptide.event", "riptide.session_id", "riptide.rule", "riptide.app",
                                "riptide.src_zone", "riptide.src", "riptide.sport", "riptide.dst_zone",
                                "riptide.dst", "riptide.dport", "riptide.program", "riptide.bytes_sent",
                                "riptide.bytes_received", "riptide.duration", "riptide.reason"],
                    "sort": [["@timestamp", "desc"]],
                    "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(q(""))}},
     "references": [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern", "id": DV}]},
]

layout = [("rt-sessions-app", "visualization", 0, 0, 16, 13), ("rt-reasons", "visualization", 16, 0, 16, 13),
          ("rt-zones", "visualization", 32, 0, 16, 13),
          ("rt-bytes-in", "visualization", 0, 13, 24, 13), ("rt-bytes-out", "visualization", 24, 13, 24, 13),
          ("rt-top-dst", "visualization", 0, 26, 24, 15), ("rt-blocked", "visualization", 24, 26, 24, 15),
          ("rt-log", "search", 0, 41, 48, 20)]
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
