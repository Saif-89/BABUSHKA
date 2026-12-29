# TP6 endpoint: the TP5 Ubuntu 24.04 host, with the official Wazuh agent already installed
# (TP5 taught the deployment). It enrols by itself at start.
# The Velociraptor endpoint agent binary is taken from the same server image used by
# the velociraptor service so the client and server versions always match.
FROM wlambert/velociraptor:latest AS velociraptor
FROM ubuntu:24.04
ARG AGENT_NAME=endpoint
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server openssh-client sshpass rsyslog iptables wget curl ca-certificates \
      sudo procps iproute2 lsb-release \
 && sed -i '/imklog/d' /etc/rsyslog.conf \
 && useradd -m -s /bin/bash dbadmin \
 && useradd -m -s /bin/bash jmartin \
 && install -o syslog -g adm -m 640 /dev/null /var/log/auth.log \
 && install -o syslog -g adm -m 640 /dev/null /var/log/syslog \
 && wget -q https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.9-1_amd64.deb -O /tmp/agent.deb \
 && WAZUH_MANAGER=wazuh.manager WAZUH_AGENT_NAME=$AGENT_NAME dpkg -i /tmp/agent.deb \
 && rm -rf /tmp/agent.deb /var/lib/apt/lists/*
COPY entrypoint.sh /usr/local/sbin/entrypoint.sh
COPY bin/ /usr/local/bin/
COPY velociraptor-client.config.yaml /usr/local/share/velociraptor/client.config.yaml
COPY --from=velociraptor /opt/velociraptor/linux/velociraptor /usr/local/bin/velociraptor
RUN chmod 755 /usr/local/sbin/entrypoint.sh /usr/local/bin/* /usr/local/bin/velociraptor \
 && chmod 600 /usr/local/share/velociraptor/client.config.yaml
ENTRYPOINT ["/usr/local/sbin/entrypoint.sh"]
