# syntax=docker/dockerfile:1.7
FROM rust:1.85-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked --bin aegis-gatewayd

FROM debian:bookworm-slim
RUN groupadd --system --gid 10001 aegis \
 && useradd --system --uid 10001 --gid aegis --home-dir /nonexistent --shell /usr/sbin/nologin aegis \
 && mkdir -p /etc/aegis /var/lib/aegis \
 && chown -R aegis:aegis /etc/aegis /var/lib/aegis
COPY --from=build /src/target/release/aegis-gatewayd /usr/local/bin/aegis-gatewayd
USER 10001:10001
EXPOSE 8765
ENV AEGIS_BIND=0.0.0.0:8765
ENTRYPOINT ["/usr/local/bin/aegis-gatewayd"]
