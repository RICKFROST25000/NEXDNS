//! Independent congestion and flow-control state for each traffic direction.
//!
//! This is a small NEXDNS controller inspired by the principles in QUIC RFC 9002.
//! It is not a QUIC implementation and does not claim wire compatibility.
//! Callers should maintain one instance for upload and another for download.

use std::time::Duration;

const MIN_DATAGRAM_SIZE: usize = 1200;
const MIN_WINDOW_PACKETS: usize = 2;
const INITIAL_WINDOW_PACKETS: usize = 10;
const MAX_WINDOW_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendDecision {
    Allowed,
    WindowFull,
    PacketTooLarge,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControllerSnapshot {
    pub congestion_window: usize,
    pub slow_start_threshold: usize,
    pub bytes_in_flight: usize,
    pub smoothed_rtt: Option<Duration>,
    pub min_rtt: Option<Duration>,
}

/// A congestion controller for one direction only.
///
/// Create separate instances for upload and download. The caller remains
/// responsible for connection-wide memory limits and per-lane receive windows.
#[derive(Debug, Clone)]
pub struct DirectionController {
    max_datagram_size: usize,
    congestion_window: usize,
    slow_start_threshold: usize,
    bytes_in_flight: usize,
    smoothed_rtt: Option<Duration>,
    rtt_variance: Option<Duration>,
    min_rtt: Option<Duration>,
    max_window: usize,
}

impl DirectionController {
    pub fn new(max_datagram_size: usize) -> Self {
        let datagram = max_datagram_size.max(MIN_DATAGRAM_SIZE);
        let initial_window = (INITIAL_WINDOW_PACKETS * datagram)
            .min((2 * datagram).max(14_720))
            .min(MAX_WINDOW_BYTES);
        Self {
            max_datagram_size: datagram,
            congestion_window: initial_window,
            slow_start_threshold: usize::MAX,
            bytes_in_flight: 0,
            smoothed_rtt: None,
            rtt_variance: None,
            min_rtt: None,
            max_window: MAX_WINDOW_BYTES,
        }
    }

    /// Set a connection-specific upper bound. Values below two datagrams are
    /// raised to the minimum safe congestion window.
    pub fn set_max_window(&mut self, max_window: usize) {
        self.max_window = max_window
            .max(MIN_WINDOW_PACKETS * self.max_datagram_size)
            .min(MAX_WINDOW_BYTES);
        self.congestion_window = self.congestion_window.min(self.max_window);
        self.slow_start_threshold = self.slow_start_threshold.min(self.max_window);
    }

    pub fn can_send(&self, bytes: usize) -> SendDecision {
        if bytes == 0 || bytes > self.max_datagram_size {
            return SendDecision::PacketTooLarge;
        }
        if self.bytes_in_flight.saturating_add(bytes) > self.congestion_window {
            return SendDecision::WindowFull;
        }
        SendDecision::Allowed
    }

    pub fn on_packet_sent(&mut self, bytes: usize) -> Result<(), SendDecision> {
        let decision = self.can_send(bytes);
        if decision != SendDecision::Allowed {
            return Err(decision);
        }
        self.bytes_in_flight += bytes;
        Ok(())
    }

    /// Acknowledge bytes and optionally provide an RTT sample for the packet.
    /// The caller must acknowledge each packet at most once.
    pub fn on_ack(&mut self, acked_bytes: usize, rtt_sample: Option<Duration>) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(acked_bytes);
        if acked_bytes == 0 {
            return;
        }

        if let Some(sample) = rtt_sample.filter(|sample| !sample.is_zero()) {
            self.min_rtt = Some(self.min_rtt.map_or(sample, |old| old.min(sample)));
            match (self.smoothed_rtt, self.rtt_variance) {
                (Some(srtt), Some(rttvar)) => {
                    let deviation = abs_duration_diff(srtt, sample);
                    self.rtt_variance = Some(weighted_duration(rttvar, 3, deviation, 1, 4));
                    self.smoothed_rtt = Some(weighted_duration(srtt, 7, sample, 1, 8));
                }
                _ => {
                    self.smoothed_rtt = Some(sample);
                    self.rtt_variance = Some(div_duration(sample, 2));
                }
            }
        }

        if self.congestion_window < self.slow_start_threshold {
            self.congestion_window = self
                .congestion_window
                .saturating_add(acked_bytes)
                .min(self.max_window);
        } else {
            let increase = self
                .max_datagram_size
                .saturating_mul(acked_bytes)
                .checked_div(self.congestion_window.max(1))
                .unwrap_or(0)
                .max(1);
            self.congestion_window = self
                .congestion_window
                .saturating_add(increase)
                .min(self.max_window);
        }
    }

    /// Report one congestion event. The caller should group packets lost in
    /// the same recovery event and call this once for that event.
    pub fn on_congestion_event(&mut self, lost_bytes: usize) {
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(lost_bytes);
        let minimum = MIN_WINDOW_PACKETS * self.max_datagram_size;
        self.congestion_window = (self.congestion_window / 2)
            .max(minimum)
            .min(self.max_window);
        self.slow_start_threshold = self.congestion_window;
    }

    pub fn snapshot(&self) -> ControllerSnapshot {
        ControllerSnapshot {
            congestion_window: self.congestion_window,
            slow_start_threshold: self.slow_start_threshold,
            bytes_in_flight: self.bytes_in_flight,
            smoothed_rtt: self.smoothed_rtt,
            min_rtt: self.min_rtt,
        }
    }
}

fn weighted_duration(
    a: Duration,
    a_weight: u32,
    b: Duration,
    b_weight: u32,
    total: u32,
) -> Duration {
    let nanos = (a.as_nanos() * u128::from(a_weight) + b.as_nanos() * u128::from(b_weight))
        / u128::from(total);
    Duration::from_nanos(nanos.min(u128::from(u64::MAX)) as u64)
}

fn div_duration(value: Duration, divisor: u32) -> Duration {
    Duration::from_nanos((value.as_nanos() / u128::from(divisor)) as u64)
}

fn abs_duration_diff(a: Duration, b: Duration) -> Duration {
    if a >= b {
        a - b
    } else {
        b - a
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_and_download_controllers_are_independent() {
        let mut upload = DirectionController::new(1200);
        let download = DirectionController::new(1200);
        let initial_download = download.snapshot().congestion_window;
        upload.on_congestion_event(1200);
        assert!(upload.snapshot().congestion_window < initial_download);
        assert_eq!(download.snapshot().congestion_window, initial_download);
    }

    #[test]
    fn enforces_window_and_datagram_limits() {
        let mut controller = DirectionController::new(1200);
        assert_eq!(controller.can_send(1201), SendDecision::PacketTooLarge);
        let window = controller.snapshot().congestion_window;
        for _ in 0..(window / 1200) {
            controller.on_packet_sent(1200).unwrap();
        }
        assert_eq!(controller.can_send(1), SendDecision::WindowFull);
    }

    #[test]
    fn acknowledgements_release_flight_and_grow_window() {
        let mut controller = DirectionController::new(1200);
        let before = controller.snapshot().congestion_window;
        controller.on_packet_sent(1200).unwrap();
        controller.on_ack(1200, Some(Duration::from_millis(80)));
        let after = controller.snapshot();
        assert_eq!(after.bytes_in_flight, 0);
        assert!(after.congestion_window > before);
        assert_eq!(after.smoothed_rtt, Some(Duration::from_millis(80)));
        assert_eq!(after.min_rtt, Some(Duration::from_millis(80)));
    }

    #[test]
    fn congestion_reduces_window_but_respects_floor() {
        let mut controller = DirectionController::new(1200);
        let before = controller.snapshot().congestion_window;
        controller.on_packet_sent(1200).unwrap();
        controller.on_congestion_event(1200);
        let after = controller.snapshot().congestion_window;
        assert!(after < before);
        assert!(after >= 2400);
    }

    #[test]
    fn configured_window_is_bounded() {
        let mut controller = DirectionController::new(1200);
        controller.set_max_window(3000);
        assert!(controller.snapshot().congestion_window <= 3000);
    }
}
