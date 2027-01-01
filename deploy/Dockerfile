# GetGo web — تجهيز VPS فقط (ما تنشرش وحدك؛ شوف deploy/README.md)
FROM rust:1-slim AS build
WORKDIR /src
COPY . .
RUN cargo build --release -p getgo-web -p getgo-cli

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /app getgo
WORKDIR /app
COPY --from=build /src/target/release/getgo-web /usr/local/bin/getgo-web
COPY --from=build /src/target/release/getgo-cli /usr/local/bin/getgo-cli
RUN mkdir -p /app/downloads /app/cache && chown -R getgo:getgo /app
USER getgo
ENV HOST=0.0.0.0 PORT=8787 GETGO_DOWNLOADS=/app/downloads GETGO_RULES_CACHE=/app/cache/rules.v1.json
EXPOSE 8787
VOLUME ["/app/downloads", "/app/cache"]
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8787/api/health || exit 1
CMD ["getgo-web"]
