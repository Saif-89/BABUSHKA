FROM node:20-alpine
WORKDIR /app
COPY package.json forwarder.mjs ./
USER node
CMD ["node", "forwarder.mjs"]
