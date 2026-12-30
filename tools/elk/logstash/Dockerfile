# Riptide's Logstash: the stock image with Riptide's pipeline in it
# (syslog on 5514, key=value, ECS, country and AS, Community ID).
# Built by "make elk"; the tag is Riptide's version.
FROM docker.elastic.co/logstash/logstash:8.17.0
ARG RIPTIDE_VERSION=dev
LABEL org.opencontainers.image.title="riptide-logstash" \
      org.opencontainers.image.description="Logstash pipeline for Riptide's firewall log" \
      org.opencontainers.image.version="${RIPTIDE_VERSION}" \
      org.opencontainers.image.source="https://github.com/farsonic/Riptide" \
      org.opencontainers.image.licenses="GPL-2.0-only"
ENV XPACK_MONITORING_ENABLED=false
RUN rm -f /usr/share/logstash/pipeline/logstash.conf
COPY pipeline/ /usr/share/logstash/pipeline/
