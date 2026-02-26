# Stage 1: Build
# Uses native arch of the build host (aarch64 on the router = no emulation needed)
FROM golang:1.21-bullseye AS builder

# Install Rust
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
ENV PATH="/root/.cargo/bin:${PATH}"

# Install build deps (bindgen needs libclang)
RUN apt-get update && apt-get install -y \
    libclang-dev clang \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY . .

# Remove any macOS-compiled libwg artifacts and rebuild for Linux
RUN rm -f libwg/libwg.a && \
    cd libwg && \
    git submodule update --init --recursive && \
    cd wireguard-go && \
    make libwg && \
    cp libwg.a ..

# Build corplink-rs (libwg.h already in libwg/)
RUN cargo build --release

# Stage 2: Runtime (minimal)
FROM debian:bullseye-slim

RUN apt-get update && apt-get install -y \
    ca-certificates \
    iproute2 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /build/target/release/corplink-rs /app/corplink-rs

EXPOSE 1080/tcp
EXPOSE 8080/tcp
EXPOSE 15353/udp

# Config mounted at /app/config.json
ENTRYPOINT ["/app/corplink-rs", "/app/config.json"]
