##### BUILDER #####
FROM rust:1.100-slim-trixie AS builder

WORKDIR /usr/src/eth-prototype

COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/usr/src/eth-prototype/target \
    cargo install --locked --path .

##### RUNNER #####
FROM debian:trixie-slim

LABEL author="Lola Rigaut-Luczak <me@laflemme.lol>"
LABEL description="Custom node that allow indexing blocks and transactions from block chains (Ethereum version)."

COPY --from=builder /usr/local/cargo/bin/eth-prototype /usr/local/bin/eth-prototype

RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*

# discv4 (optional: publishing it lets other nodes find us)
EXPOSE 30303/udp

# default env
ENV RUST_LOG="eth_prototype=info"
ENV NETWORK="ethereum_mainnet"
# Extra flags, e.g. ARGS="--no-receipts"
ENV ARGS=""

# Extra flags can also be given with `command:`
ENTRYPOINT ["/bin/sh", "-c", "exec eth-prototype ${NETWORK} ${ARGS} \"$@\"", "--"]