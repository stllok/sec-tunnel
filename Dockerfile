# syntax=docker/dockerfile:1
FROM rust:1-alpine AS builder

RUN apk add --no-cache musl-dev

WORKDIR /build
COPY Cargo.toml Cargo.lock* ./
# Cache dependency layer
RUN mkdir src && touch src/lib.rs && echo "fn main() {}" > src/main.rs && cargo build --release && rm -rf src

COPY src ./src
RUN touch src/main.rs src/lib.rs \
    && cargo build --release --bin sec-tunnel

FROM scratch
COPY --from=builder /build/target/release/sec-tunnel /sec-tunnel

USER 65532:65532
EXPOSE 1080/tcp
ENTRYPOINT ["/sec-tunnel"]
CMD ["--config", "/etc/sec-tunnel/config.toml"]
