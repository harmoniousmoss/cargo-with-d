# syntax=docker/dockerfile:1

# ---------------------------------------------------------------------------
# Stage 1: Test + release build (LDC + DUB on digest-pinned debian:bookworm-slim)
# ---------------------------------------------------------------------------
FROM public.ecr.aws/docker/library/debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS builder

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        dub \
        gcc \
        ldc \
        libcurl4-openssl-dev \
        libevent-dev \
        libsqlite3-dev \
        pkg-config \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY dub.sdl ./
COPY src ./src
COPY tests ./tests
COPY urls.txt ./urls.txt

RUN dub test --compiler=ldc2
RUN dub build --compiler=ldc2 --build=release --config=application

# ---------------------------------------------------------------------------
# Stage 2: Minimal runtime (no curl/wget/shell tools needed for healthcheck)
# ---------------------------------------------------------------------------
FROM public.ecr.aws/docker/library/debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        libcurl4 \
        libevent-2.1-7 \
        libsqlite3-0 \
        zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --uid 10001 appuser \
    && mkdir -p /data \
    && chown appuser:appuser /data \
    && chmod 0700 /data

WORKDIR /app
COPY --from=builder /app/bin/cargo-backend /app/cargo-backend
COPY --from=builder /app/urls.txt /app/urls.txt
RUN chown appuser:appuser /app/cargo-backend /app/urls.txt \
    && chmod 0555 /app/cargo-backend \
    && chmod 0444 /app/urls.txt

USER appuser

ENV APP_ENV=production
ENV HOST=0.0.0.0
ENV PORT=8080
ENV DATABASE_PATH=/data/cargo.db
ENV URLS_FILE=/app/urls.txt

EXPOSE 8080

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=5 \
  CMD ["/app/cargo-backend", "--healthcheck"]

ENTRYPOINT ["/app/cargo-backend"]
