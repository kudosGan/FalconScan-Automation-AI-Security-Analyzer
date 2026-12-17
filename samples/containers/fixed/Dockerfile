# Panda Test container - FIXED example. Made up for testing Falcon Scan; every value is fake.
FROM node:20.11-alpine3.19
RUN apk add --no-cache curl && rm -rf /var/cache/apk/*
RUN adduser -D app
WORKDIR /app
COPY --chown=app package.json package-lock.json ./
RUN npm ci --omit=dev
COPY --chown=app src ./src
USER app
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s CMD wget -qO- http://localhost:3000/health || exit 1
CMD ["node", "src/server.js"]
