# syntax=docker/dockerfile:1

FROM node:26.15.1-alpine AS builder

WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY . .
RUN npm run build

FROM nginxinc/nginx-unprivileged:1.31-alpine AS runtime

USER root

RUN apk upgrade --no-cache \
    && mkdir -p /opt/portal /etc/nginx/conf.d /usr/share/nginx/html \
    && rm -rf /usr/share/nginx/html/*

COPY --from=builder --chown=101:0 /app/dist /usr/share/nginx/html
COPY --chown=101:0 nginx/default.conf.template /opt/portal/default.conf.template
COPY --chown=101:0 nginx/99-portal-config.sh /docker-entrypoint.d/99-portal-config.sh

RUN chown -R 101:0 /opt/portal /etc/nginx/conf.d /usr/share/nginx/html \
    && chmod 0755 /docker-entrypoint.d/99-portal-config.sh \
    && chmod 0644 /opt/portal/default.conf.template

ENV PORTAL_BRAND_NAME="TiroCrypt" \
    PORTAL_BRAND_TAGLINE="Enterprise Encryption Console" \
    PORTAL_CIPHERTEXT_PREFIX="tc:v1:" \
    PORTAL_TOKEN_PREFIX="tc_tok_" \
    PORTAL_METRIC_PREFIX="tirocrypt" \
    PORTAL_CLI_NAME="tirocrypt-cli" \
    PORTAL_API_BASE="/api" \
    PORTAL_ENABLE_PLAYGROUND="false" \
    PORTAL_OIDC_ENABLED="false" \
    PORTAL_OIDC_ISSUER="" \
    PORTAL_OIDC_CLIENT_ID="" \
    PORTAL_OIDC_AUDIENCE="" \
    PORTAL_OIDC_TOKEN_FIELD="access_token" \
    PORTAL_OIDC_CONNECT_ORIGINS="" \
    PORTAL_OIDC_REDIRECT_URI="" \
    PORTAL_OIDC_SCOPES="openid profile email" \
    VAULT_UPSTREAM_URL="http://tirocrypt:8200" \
    VAULT_UPSTREAM_SSL_VERIFY="on" \
    VAULT_UPSTREAM_CA_CERT=""

USER 101

EXPOSE 8080

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1
