FROM node:20-slim

WORKDIR /app

# Install libjemalloc2 so freed libvips/libaom native pages return to Linux within 1s
# instead of pinning 256MB+ fragmented glibc arenas on 512MB Render Free containers.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libjemalloc2 \
    && rm -rf /var/lib/apt/lists/* \
    && JEMALLOC_PATH="$(find /usr/lib -name 'libjemalloc.so.2' | head -n 1)" \
    && test -n "$JEMALLOC_PATH" \
    && ln -sf "$JEMALLOC_PATH" /usr/local/lib/libjemalloc.so.2

COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY server.js pipeline.js lens-translator.js lens-proto.js debug-store.js ./

ENV LD_PRELOAD=/usr/local/lib/libjemalloc.so.2
ENV MALLOC_CONF="background_thread:true,dirty_decay_ms:1000,muzzy_decay_ms:1000,narenas:2"
ENV MALLOC_ARENA_MAX=2
ENV NODE_OPTIONS="--max-old-space-size=160"
ENV PORT=7860
ENV NODE_ENV=production

EXPOSE 7860

CMD ["node", "server.js"]
