# NEXDNS Protocol Design

## Status

NEXDNS is an independent DNS-tunnelling protocol under development. The current Rust crate contains foundational frame, QNAME, DNS query, authenticated-encryption, and directional congestion-control primitives. It is not yet a complete or production-ready VPN.

NEXDNS does not promise wire compatibility with Slipstream or any other tunnel.

## Transport architecture

The initial transport is DNS over ordinary DNS resolvers:

- Client-to-server payloads are carried in encoded DNS query names.
- Server-to-client payloads are carried in DNS responses, initially using TXT records.
- EDNS(0) is used to advertise a receiver's supported UDP DNS message size.
- DNS message size must be selected using measured resolver and path behaviour. An advertised EDNS size is not a guarantee that a response of that size will arrive without fragmentation, filtering, or loss.

The protocol codec is separate from the socket runtime. Linux server and Android client code will share the Rust protocol crate.

## Asymmetric transport control

Upload and download are separate congestion-controlled directions. Each direction has its own:

- Congestion window.
- Bytes-in-flight accounting.
- Smoothed RTT and RTT variance.
- Minimum observed RTT.
- Slow-start threshold.
- Configured maximum window.

The initial controller is a conservative foundation inspired by congestion-control principles in QUIC RFC 9002. It is not a QUIC implementation and does not implement QUIC packet numbers, ACK ranges, pacing, PTO, connection IDs, TLS, or QUIC wire format.

The runtime must create independent controller instances for upload and download. It must also enforce connection-wide and per-lane memory limits. A congestion window is not a substitute for receiver flow control.

## Download optimisation

The download path should be tuned using measured useful application throughput, not raw DNS response bytes alone.

Planned mechanisms:

1. Adaptive EDNS response-size probing with safe fallback.
2. Bounded TXT response payload sizing.
3. Adaptive polling based on queued server data and measured RTT.
4. Independent download request concurrency and receive windows.
5. Loss-aware retransmission and FEC.
6. Per-resolver performance tracking.

Increasing concurrency, response size, or polling frequency can make performance worse when a resolver throttles requests or the path fragments large UDP responses. Changes must be measured and backed off when loss, timeout rate, or latency rises.

## Reliability and security requirements

Before production use, NEXDNS still requires:

- A reviewed session handshake and key derivation design.
- Unique nonce allocation, replay protection, and key rotation.
- Strict DNS response parsing and transaction/question validation.
- Bounded fragment reassembly with expiry and duplicate handling.
- Congestion recovery and retransmission timers.
- Resolver throttling detection and rate limiting.
- Fuzzing and interoperability tests.

The current ChaCha20-Poly1305 wrapper is only an AEAD primitive. It is not a complete secure channel.

## Standards references

- RFC 1035: Domain Names - Implementation and Specification.
- RFC 6891: Extension Mechanisms for DNS (EDNS(0)).
- RFC 8085: UDP Usage Guidelines.
- RFC 9000: QUIC: A UDP-Based Multiplexed and Secure Transport.
- RFC 9002: QUIC Loss Detection and Congestion Control.
- RFC 9250: DNS over Dedicated QUIC Connections (DoQ).

These standards are design references. NEXDNS is not claiming compliance with QUIC or DoQ.
