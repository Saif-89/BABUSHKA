FROM node:20-alpine

# CA certificates are required to fetch the public HTTPS feeds at runtime.
RUN apk add --no-cache ca-certificates

WORKDIR /app
COPY package.json server.mjs ./

ENV NODE_ENV=production \
    PORT=9000

USER node
EXPOSE 9000

CMD ["node", "server.mjs"]
