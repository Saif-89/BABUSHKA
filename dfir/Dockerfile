FROM wlambert/velociraptor:latest AS velox

# The Velociraptor binary is dynamically linked against glibc, so the wrapper
# runs on Debian slim rather than Alpine/musl.
FROM node:20-bookworm-slim
COPY --from=velox /opt/velociraptor/linux/velociraptor /usr/local/bin/velociraptor
RUN chmod 755 /usr/local/bin/velociraptor
WORKDIR /app
COPY package.json entrypoint.sh server.mjs ./
RUN chmod 755 entrypoint.sh
ENV VELOX_BIN=/usr/local/bin/velociraptor PORT=9010
EXPOSE 9010
ENTRYPOINT ["/app/entrypoint.sh"]
