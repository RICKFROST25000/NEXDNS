# NEXDNS Development Roadmap

## Phase 1: Protocol foundations
- [x] Shared Rust protocol crate.
- [x] Framed lane payload format.
- [x] Base32 QNAME encoding and domain validation.
- [x] DNS TXT query construction and basic question parsing.
- [x] ChaCha20-Poly1305 primitive wrapper.
- [x] Independent directional congestion-control foundation.

## Phase 2: DNS transport
- [ ] Strict DNS parser with safe compression-pointer handling.
- [ ] TXT response encoder and decoder.
- [ ] Bounded fragmentation and reassembly with packet IDs, fragment indexes, expiry, and duplicate handling.
- [ ] DNS response validation against transaction ID, question, type, class, flags, and response code.
- [ ] EDNS size probing and fallback.
- [ ] Resolver UDP transport with timeout, retry, and rate-limit handling.
- [ ] Client-server loopback integration tests.

## Phase 3: Reliable tunnel runtime
- [ ] ACK ranges or equivalent selective acknowledgement.
- [ ] Retransmission timers and loss detection.
- [ ] Separate upload and download controllers wired into the runtime.
- [ ] Per-lane and connection-wide flow control.
- [ ] Adaptive download polling and request concurrency.
- [ ] Loss-aware FEC and bounded reordering buffers.

## Phase 4: Security
- [ ] Reviewed handshake and key derivation.
- [ ] Nonce allocation and replay protection.
- [ ] Key rotation and authentication policy.
- [ ] Threat model and security review.

## Phase 5: Platforms
- [ ] Linux VPS server.
- [ ] Android VPN client, initially targeting Android 9 and ARMv7.
- [ ] Native library packaging and device-level tests.

## Phase 6: Optional direct QUIC transport
- [ ] Evaluate native QUIC as a separate transport for networks that permit direct UDP.
- [ ] Keep DNS and direct QUIC modes distinct.
- [ ] Benchmark both modes under the same network conditions.

A phase is not complete merely because its source files exist. It requires passing automated tests and documented runtime measurements.
