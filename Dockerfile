# syntax=docker/dockerfile:1
# Multi-Stage: build (TS) → deps-prod (semver) → runner (node26-alpine + trivy).
# Gotcha-Vermerk: aquasec/trivy:0.68.0 existiert auf Docker Hub MAHR (404, Tags
# rotieren) — gepinnt ist 0.77.0 (01.12.2026), bei Upgrade unten anpassen.
# Trivy ist der Trust-Root der ganzen Audit-Pipeline → Tag UND Index-Digest
# gepinnt (Tag-Re-Pointing würde fremden Scanner-Code einbauen).
# Seit v1.8.2 trackt der eigene Image-Scan Digest-Pins weiter: der TAG wird auf
# Freshness geprüft und eine Tag-Mutation (gleicher Tag, anderer Digest) wird
# gemeldet — der CVE-Scan des Digests bleibt aus (unveränderlich). Ein Trivy-
# Bump kommt daher als Report-Fund, aber bewusst ohne Auto-PR.

FROM node:26.13.1-alpine3.24 AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN --mount=type=cache,id=npm,target=/root/.npm npm ci
COPY tsconfig.json ./
COPY src ./src
RUN ./node_modules/.bin/tsc

FROM node:26.13.1-alpine3.24 AS deps-prod
WORKDIR /app
COPY package.json package-lock.json ./
RUN --mount=type=cache,id=npm,target=/root/.npm npm ci --omit=dev

FROM node:26.13.1-alpine3.24 AS runner
ENV NODE_ENV=production
ENV TZ=Europe/Berlin
ENV TRIVY_CACHE_DIR=/app/.cache/trivy
ENV COREPACK_HOME=/app/.cache/corepack
COPY --from=aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 /usr/local/bin/trivy /usr/local/bin/trivy
# TZ=Europe/Berlin: Busybox-crond löst Zeitzonen via zoneinfo auf → tzdata nötig
# git: Renovate (`--platform=local`) arbeitet auf einem echten Checkout (v1.7.0)
RUN apk add --no-cache tzdata git
# Renovate-CLI (v1.7.0): SEPARAT gepinnt, NICHT in package.json — AGPL-3.0-only
# und ~124 transitive Deps würden unsere eigene Pins-Policy sprengen. Läuft
# ausschliesslich als Analyse (`--dry-run=lookup`); PRs macht der Scanner.
# corepack: seit Node 25 nicht mehr im Image, nötig für den pnpm-Lockfile-Regen.
RUN npm i -g corepack@0.37.0
RUN npm i -g renovate@44.222.1 \
  && ln -sf "$(npm root -g)/renovate/dist/renovate.js" /usr/local/bin/renovate
WORKDIR /app
COPY --from=build /app/dist ./dist
COPY --from=deps-prod /app/node_modules ./node_modules
COPY bin ./bin
# reports/logs/cache/crontabs müssen node gehören (Volumes mounten auf dieselben Pfade)
RUN mkdir -p /app/reports /app/logs /app/.cache/trivy /app/.cache/corepack /app/crontabs /app/tmp \
  && chown -R node:node /app
# KEIN `USER node`: busybox crond MUSS als root laufen — es lädt Crontab-Files nur
# bei st_uid==0 (crond.c:440, DAEMON_UID) und demoted Jobs selbst via setuid auf
# den File-Owner (→ Jobs laufen als node, ENV mit Secrets wird vererbt). Als
# non-root: Files werden still ignoriert UND Jobs sterben an setgroups(EPERM).
# Bug-Quelle vor 02.11.2026: unter `USER node` feuerte der 16:00-Cron nie.
# Container-Root ist hier ausdrücklich nur für crond; Scanner-Job läuft als node.
# Healthcheck (v1.7.6): 26 h statt 48 h — ein einzelner verpasster Nachtlauf
# soll den Container noch am Folgetag auf `unhealthy` drehen (Coolify meldet
# Status-Wechsel per Telegram). Tageslauf = 24 h, 2 h Puffer.
HEALTHCHECK --interval=15m --timeout=10s --start-period=2m --retries=3 \
  CMD test $(( $(date +%s) - $(stat -c %Y /app/reports/.heartbeat 2>/dev/null || echo 0) )) -lt 93600
ENTRYPOINT ["/bin/sh", "/app/bin/entrypoint.sh"]
