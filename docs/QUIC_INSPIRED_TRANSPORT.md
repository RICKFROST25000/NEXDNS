# NEXDNS QUIC-Inspired Transport

## Scope

NEXDNS uses DNS as its carrier. It does not embed an ordinary QUIC connection inside DNS and does not claim QUIC wire compatibility. This document describes transport algorithms adapted from QUIC concepts for a request-response DNS carrier.

## Implemented foundation

- NEXDNS-specific selective ACK ranges, encoded in descending packet-number order.
- A bounded ACK range count of 32 per ACK frame.
- A received-packet tracker retaining at most 4096 packet numbers.
- RTT sampling with minimum, latest, smoothed RTT, and RTT variance.
- Packet-threshold loss detection using a threshold of three packets.
- Time-threshold loss detection using 9/8 of the larger of latest and smoothed RTT.
- A probe timeout estimate based on smoothed RTT, RTT variance, and a bounded ACK-delay allowance.
- Bytes-in-flight accounting for ACK-eliciting packets.

The ACK encoding is an NEXDNS format, not QUIC's wire format. Packet timestamps are supplied by the runtime as monotonic durations.

## Runtime integration still required

The current modules are algorithmic foundations. The DNS runtime must still:

1. Assign monotonically increasing packet numbers per sending direction.
2. Record packet send timestamps and the number of bytes charged to congestion control.
3. Include ACK frames in normal DNS traffic where possible.
4. Process ACK frames exactly once and reject invalid ranges.
5. Schedule retransmission of lost application data using new packet numbers.
6. Apply congestion-window updates and pacing before submitting DNS requests.
7. Trigger probe traffic when the PTO deadline expires, without retransmitting all outstanding data.
8. Keep retransmission buffers bounded and avoid retransmitting stale or already acknowledged data.
9. Keep upload and download recovery state independent.
10. Couple the download request scheduler to resolver-specific timeout and rate-limit measurements.

A DNS query is a request opportunity, not a freely available downstream packet slot. Therefore, the download scheduler must maintain a measured number of outstanding requests and adapt it to useful response throughput, resolver throttling, loss, and RTT.

## Important limitation

These modules do not yet increase real throughput by themselves. They become useful only after the client and server runtime use them to schedule, acknowledge, recover, and pace actual DNS-carried tunnel packets. Performance must be measured against the same resolver, VPS, client network, and test workload used for the Slipstream baseline.
