# NEXDNS

NEXDNS is an independent DNS transport and tunnelling project. The client and server are designed together around a documented protocol. Slipstream-Rust is used only as a public engineering reference; NEXDNS does not aim for wire compatibility with Slipstream.

## Current status

Stage 0 establishes the Rust workspace and shared protocol crate. The next implementation step adds strict DNS wire handling and QNAME payload encoding. This is not yet a working VPN or production DNS tunnel.

## Workspace

- `protocol/`: shared frame, cryptography and DNS transport primitives.
- `docs/PROTOCOL.md`: NEXDNS protocol draft.
- `docs/ROADMAP.md`: staged delivery plan.

## Build and test

```sh
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

The first Android target remains Android 9 on ARMv7 (`armeabi-v7a`). Android integration will follow only after the protocol and Linux server have reliable tests.
