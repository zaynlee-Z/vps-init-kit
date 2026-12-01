FROM docker.io/zoeyvid/npmplus:2026-11-18-r1@sha256:de97158ec24f463ce2b7fe6bbac58afe0ee9f4e2eb6beed380b9af041b1abcf6
COPY patch-logging.sh /tmp/vpskit-patch-logging.sh
RUN sh /tmp/vpskit-patch-logging.sh && rm /tmp/vpskit-patch-logging.sh
