# Babushka API image.
# Builds the TypeScript sources, then ships a slim runtime that also carries the
# independent script-validation tools (bash + shellcheck). Without those two the
# validator reports "unverifiable" and execution stays blocked by policy - which
# is the intended fail-closed behaviour, but having them inside the image makes
# the remediation workflow fully functional out of the box.

# ---------------------------------------------------------------- build stage
FROM node:22-bookworm-slim AS build
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json ./
COPY src ./src
RUN npm run build


# -------------------------------------------------------------- runtime stage
FROM node:22-bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bash \
        shellcheck \
        ca-certificates \
        openssh-client \
        tini \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

ENV NODE_ENV=production \
    PORT=8080 \
    BABUSHKA_LOG_LEVEL=info

COPY --from=build /app/package.json /app/package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY --from=build /app/dist ./dist

# Run unprivileged. The node image ships a "node" user with a fixed uid/gid.
USER node

EXPOSE 8080

HEALTHCHECK --interval=20s --timeout=5s --start-period=30s --retries=5 \
    CMD node -e "fetch('http://127.0.0.1:8080/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

ENTRYPOINT ["/usr/bin/tini", "-s", "--"]
CMD ["node", "dist/index.js"]
