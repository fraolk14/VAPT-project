FROM node:20-alpine AS builder

WORKDIR /app
ARG VITE_API_BASE_URL=
ENV VITE_API_BASE_URL=$VITE_API_BASE_URL
COPY package*.json ./
RUN npm ci --legacy-peer-deps --no-audit --no-fund
COPY . .
RUN npm run build

FROM nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10
RUN apk add --no-cache openssl
COPY --from=builder /app/dist /usr/share/nginx/html
COPY nginx/default.conf.template /etc/nginx/templates/default.conf.template
COPY nginx/vap/ /etc/nginx/vap/
COPY nginx/15-vap-tls.sh /docker-entrypoint.d/15-vap-tls.sh
RUN chmod 755 /docker-entrypoint.d/15-vap-tls.sh && rm -f /etc/nginx/conf.d/default.conf
ENV HTTP_MODE=redirect \
    AGENT_HTTP=on \
    PUBLIC_HTTPS_PORT=443 \
    TLS_HOSTNAMES=localhost \
    NGINX_ENVSUBST_FILTER="^(HTTP_MODE|AGENT_HTTP|PUBLIC_HTTPS_PORT)$"
EXPOSE 80 443
