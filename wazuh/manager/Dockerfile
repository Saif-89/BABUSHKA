FROM wlambert/velociraptor:latest AS velociraptor
FROM wazuh/wazuh-manager:4.14.9

COPY integrations/custom-babushka /var/ossec/integrations/custom-babushka
RUN python3 -c "p='/var/ossec/integrations/custom-babushka'; b=open(p,'rb').read(); open(p,'wb').write(b.replace(b'\r\n',b'\n'))" \
    && chmod 750 /var/ossec/integrations/custom-babushka \
    && chown root:wazuh /var/ossec/integrations/custom-babushka

# Velociraptor endpoint agent: same binary version as the velociraptor service.
# The s6 service starts it next to the Wazuh manager; config + writeback live on
# the wazuh-manager-velox volume so the client ID survives container recreation.
COPY --from=velociraptor /opt/velociraptor/linux/velociraptor /usr/local/bin/velociraptor
COPY velociraptor-client.config.yaml /usr/local/share/velociraptor/client.config.yaml
COPY velociraptor-run /etc/services.d/velociraptor/run
RUN chmod 755 /usr/local/bin/velociraptor /etc/services.d/velociraptor/run \
    && chmod 600 /usr/local/share/velociraptor/client.config.yaml
