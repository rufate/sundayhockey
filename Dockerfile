FROM node:22-alpine

WORKDIR /app
ENV NODE_ENV=production

RUN addgroup -S -g 20001 hockey && \
    adduser -S -D -H -u 20001 -G hockey hockey

COPY package*.json ./

RUN npm ci --omit=dev --no-audit --no-fund && \
    npm cache clean --force

COPY --chown=hockey:hockey . .

RUN mkdir -p /app/state && \
    chown hockey:hockey /app /app/state

ENV ADMIN_SESSION_FILE=/app/state/admin-sessions.json
ENV PORTAL_DATA_FILE=/app/state/data.json
ENV PORTAL_SETTINGS_BACKUP_FILE=/app/state/app-settings.backup.json
ENV PORTAL_SNAPSHOT_DIR=/app/state/data-backups

USER hockey

EXPOSE 3000

CMD ["node", "server.js"]
