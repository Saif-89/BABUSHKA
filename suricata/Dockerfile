FROM jasonish/suricata:latest

USER root

# Pull the Emerging Threats Open ruleset at build time so the sensor starts with
# real signatures (no runtime download needed). If the feed is unreachable the
# build fails rather than silently shipping an empty ruleset.
RUN suricata-update update-sources \
 && suricata-update --no-test \
 && suricata -T -c /etc/suricata/suricata.yaml -v

COPY local.rules /etc/suricata/local.rules
RUN cat /etc/suricata/local.rules >> /var/lib/suricata/rules/suricata.rules \
 && suricata -T -c /etc/suricata/suricata.yaml -v
