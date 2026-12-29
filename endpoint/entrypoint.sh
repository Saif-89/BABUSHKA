#!/bin/bash
# Start the services an ordinary Linux host would run, then keep the container alive.
rsyslogd
mkdir -p /run/sshd && /usr/sbin/sshd
# Wazuh agent: restore the enrolment key from the per-endpoint state volume so a
# recreated container keeps its agent ID instead of trying to re-enrol (the
# manager rejects a duplicate agent name). After start, persist the key again.
mkdir -p /var/lib/wazuh-state
if [ -s /var/lib/wazuh-state/client.keys ] && [ ! -s /var/ossec/etc/client.keys ]; then
  install -o root -g wazuh -m 640 /var/lib/wazuh-state/client.keys /var/ossec/etc/client.keys
fi
[ -x /var/ossec/bin/wazuh-control ] && /var/ossec/bin/wazuh-control start
( while true; do
    if [ -s /var/ossec/etc/client.keys ]; then
      cp /var/ossec/etc/client.keys /var/lib/wazuh-state/client.keys.tmp 2>/dev/null \
        && mv /var/lib/wazuh-state/client.keys.tmp /var/lib/wazuh-state/client.keys 2>/dev/null
    fi
    sleep 10
  done ) &
# Velociraptor endpoint agent. The config and writeback file live on a per-endpoint
# volume (/etc/velociraptor) so the client keeps its identity across container
# recreation; the image only carries the template config and the binary.
if [ -x /usr/local/bin/velociraptor ]; then
  mkdir -p /etc/velociraptor
  if [ ! -f /etc/velociraptor/client.config.yaml ]; then
    install -m 600 /usr/local/share/velociraptor/client.config.yaml /etc/velociraptor/client.config.yaml
  fi
  ( while true; do
      /usr/local/bin/velociraptor --config /etc/velociraptor/client.config.yaml client >>/var/log/velociraptor-client.log 2>&1
      sleep 5
    done ) &
fi
exec tail -F /var/log/auth.log
