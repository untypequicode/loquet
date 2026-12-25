# syntax=docker/dockerfile:1

FROM node:24-slim AS build
RUN npm install --global pnpm@12.9.0 \
    && apt-get update \
    && apt-get install --yes --no-install-recommends brotli \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /site
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY . .
# Mesure d'audience, désactivée si c'est vide. Rien de secret : ces valeurs sont dans les pages.
ARG PUBLIC_UMAMI_URL="" PUBLIC_UMAMI_ID="" PUBLIC_UMAMI_DOMAINS=""
RUN pnpm build
# Compressé une fois pour toutes, au lieu de l'être à chaque visite.
RUN find dist -type f -size +1k \( -name '*.html' -o -name '*.css' -o -name '*.js' \
        -o -name '*.svg' -o -name '*.xml' -o -name '*.cast' \) \
        -exec brotli --quality=11 --keep {} \; -exec gzip --best --keep {} \;

# Un serveur de fichiers écrit en Rust, et rien d'autre.
FROM joseluisq/static-web-server:2-alpine
COPY --from=build /site/dist /public
COPY serveur.toml /etc/serveur.toml
ENV SERVER_CONFIG_FILE=/etc/serveur.toml \
    SERVER_PORT=8080 \
    SERVER_ROOT=/public \
    SERVER_LOG_LEVEL=warn \
    SERVER_COMPRESSION=false \
    SERVER_COMPRESSION_STATIC=true \
    SERVER_CACHE_CONTROL_HEADERS=false \
    SERVER_HEALTH=true \
    SERVER_IGNORE_HIDDEN_FILES=false \
    SERVER_ERROR_PAGE_404=404.html \
    SERVER_REDIRECT_TRAILING_SLASH=true
USER 65534:65534
EXPOSE 8080
