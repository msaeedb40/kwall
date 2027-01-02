# syntax=docker/dockerfile:1.7

# ---- Stage 1: Dependencies ----
FROM node:26-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

# ---- Stage 2: Build (Angular 22.3.0 + Tailwind CSS v4) ----
FROM deps AS builder
WORKDIR /app
COPY angular.json tsconfig.json .postcssrc.json ./
COPY public ./public
COPY src ./src
RUN npm run build -- --configuration production

# ---- Stage 3: Minimal Non-Root Runtime ----
FROM nginxinc/nginx-unprivileged:1.27-alpine AS runtime
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder --chown=101:101 /app/dist/kwall-secobs/browser /usr/share/nginx/html
USER 101
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1
CMD ["nginx", "-g", "daemon off;"]
