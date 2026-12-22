FROM rust:1.96-slim-bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY README.md LICENSE-MIT LICENSE-APACHE ./
COPY crates ./crates

RUN cargo build --release --locked -p pactox

FROM gcr.io/distroless/cc-debian12:nonroot

LABEL org.opencontainers.image.source="https://github.com/jrsimog/pactox"
LABEL org.opencontainers.image.description="All-in-one Rust auditor for MCP contracts, multi-LLM JSON Schema compatibility, token budgets, and surface security."
LABEL org.opencontainers.image.licenses="MIT OR Apache-2.0"
LABEL io.modelcontextprotocol.server.name="io.github.jrsimog/pactox"

COPY --from=builder /app/target/release/pactox /usr/local/bin/pactox

ENTRYPOINT ["/usr/local/bin/pactox"]
