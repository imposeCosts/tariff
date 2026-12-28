# syntax=docker/dockerfile:1
# Tariff: one image for both roles. `serve` answers queries; `sync` (run by cron or the
# compose sidecar) is the only writer. Both use the database in the /data volume.

FROM node:26-slim AS build
WORKDIR /src
RUN npm install --global --no-fund --no-audit pnpm@12.29.0
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY tsconfig.json ./
COPY src ./src
RUN pnpm build && pnpm prune --prod

FROM node:26-slim
ENV NODE_ENV=production \
    TARIFF_DATA_DIR=/data \
    TARIFF_LISTEN=0.0.0.0:8787
WORKDIR /app
COPY --from=build /src/package.json ./
COPY --from=build /src/node_modules ./node_modules
COPY --from=build /src/dist ./dist
COPY LICENSE NOTICE.md ./
RUN mkdir -p /data && chown node:node /data
USER node
VOLUME ["/data"]
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
  CMD ["node", "-e", "fetch('http://127.0.0.1:8787/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
ENTRYPOINT ["node", "/app/dist/cli.js"]
CMD ["serve", "--http"]
