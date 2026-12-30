# Riptide's ELK setup: waits for Elasticsearch and Kibana, loads the
# index template, the data view, the charts, the map and the dashboard,
# and exits. Run again after an upgrade: it overwrites its own objects.
FROM python:3.12-alpine
ARG RIPTIDE_VERSION=dev
LABEL org.opencontainers.image.title="riptide-elk-setup" \
      org.opencontainers.image.version="${RIPTIDE_VERSION}" \
      org.opencontainers.image.source="https://github.com/farsonic/Riptide" \
      org.opencontainers.image.licenses="GPL-2.0-only"
COPY kibana-setup.py /kibana-setup.py
ENTRYPOINT ["python3", "-u", "/kibana-setup.py"]
CMD ["http://localhost:5601", "http://localhost:9200"]
