# Drishti engine worker image (spec §8).
#
# One image runs the single `drishti` binary in worker mode:
#   docker run --rm <flags> drishti-worker worker --input /in/F --out /out
# The sandbox itself (no network, read-only rootfs, dropped capabilities,
# seccomp, limits) is applied by docker/run-worker.sh, not by the image: the
# same image also runs interactively on a trusted machine.
#
# Build:  docker build -f docker/Dockerfile -t drishti-worker .

FROM rust:1.100-slim AS build
WORKDIR /src
# Cache dependency compilation: copy manifests first.
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
COPY schema ./schema
COPY migrations ./migrations
# The server embeds the built UI (rust-embed); keep the built assets.
COPY web/dist ./web/dist
RUN cargo build --release -p drishti-cli

FROM debian:trixie-slim AS runtime
# A non-root, no-login account that owns nothing outside /work and /out.
RUN useradd --system --uid 10000 --shell /usr/sbin/nologin --create-home worker \
    && mkdir -p /work /out /in \
    && chown worker:worker /work /out
# curl is only for the no-network integration test (docker/test-no-network.sh);
# it is never invoked by the worker itself.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/drishti /usr/local/bin/drishti
USER worker
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/drishti"]
CMD ["worker", "--input", "/in/input.bin", "--out", "/out"]
