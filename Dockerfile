# syntax=docker/dockerfile:1
# Ringtrust PoC — one container: relay server + static browser client.
ARG NODE_IMAGE=node:24-bookworm-slim@sha256:873f586f3794f52281bd039bf02c048a0be08fde619338f9941bad1eb6b34530

FROM ${NODE_IMAGE} AS build
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ openssl \
 && sha256sum /var/lib/apt/lists/*InRelease \
 && dpkg-query -W -f='build-pkg ${Package}=${Version}\n' apt gpgv debian-archive-keyring openssl libssl3 python3 make g++ \
 && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY tsconfig.json ./
COPY scripts ./scripts
COPY src ./src
COPY test ./test
RUN npm test && node scripts/build.mjs && npm prune --omit=dev --no-audit --no-fund

FROM ${NODE_IMAGE} AS runtime
ENV NODE_ENV=production RT_DATA=/data RT_PUBLIC=/app/public RT_PORT=8080
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
 && sha256sum /var/lib/apt/lists/*InRelease \
 && dpkg-query -W -f='runtime-pkg ${Package}=${Version}\n' apt gpgv debian-archive-keyring ca-certificates openssl libssl3 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build --chown=root:root /src/node_modules ./node_modules
COPY --from=build --chown=root:root /src/dist/server.mjs /src/dist/verify-worker.mjs /src/dist/healthcheck.mjs ./
COPY --from=build --chown=root:root /src/dist/public ./public
COPY --from=build --chown=root:root /src/package.json ./package.json
RUN mkdir -p /data && chown node:node /data && chmod 700 /data
USER node
EXPOSE 8080
VOLUME ["/data"]
HEALTHCHECK --interval=30s --timeout=3s CMD ["node", "--use-system-ca", "healthcheck.mjs"]
CMD ["node", "server.mjs"]
