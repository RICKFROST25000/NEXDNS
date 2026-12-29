//! QUIC-inspired packet loss detection and RTT estimation for NEXDNS.
//!
//! This module supplies transport algorithms, not QUIC wire compatibility.
//! The caller provides monotonic timestamps and ensures each ACK is processed
//! only once. Retransmission scheduling and DNS polling remain runtime duties.

use crate::ack::{AckError, AckFrame};
use std::collections::BTreeMap;
use std::time::Duration;
use thiserror::Error;

const PACKET_THRESHOLD: u64 = 3;
const INITIAL_RTT: Duration = Duration::from_millis(333);
const MIN_RTO: Duration = Duration::from_millis(1);
const MAX_ACK_DELAY: Duration = Duration::from_millis(25);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RecoveryError {
    #[error("packet number was already sent")]
    DuplicatePacketNumber,
    #[error("packet size must be greater than zero")]
    InvalidPacketSize,
    #[error("ACK frame is invalid")]
    InvalidAck,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryEvent {
    pub acknowledged: Vec<u64>,
    pub lost: Vec<u64>,
    pub acknowledged_bytes: usize,
    pub lost_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RttSnapshot {
    pub latest: Option<Duration>,
    pub minimum: Option<Duration>,
    pub smoothed: Duration,
    pub variance: Duration,
}

#[derive(Debug, Clone)]
struct SentPacket {
    sent_at: Duration,
    bytes: usize,
    ack_eliciting: bool,
}

#[derive(Debug)]
pub struct LossRecovery {
    sent: BTreeMap<u64, SentPacket>,
    bytes_in_flight: usize,
    largest_acked: Option<u64>,
    largest_sent: Option<u64>,
    latest_rtt: Option<Duration>,
    min_rtt: Option<Duration>,
    smoothed_rtt: Duration,
    rtt_variance: Duration,
}

impl Default for LossRecovery {
    fn default() -> Self {
        Self::new()
    }
}

impl LossRecovery {
    pub fn new() -> Self {
        Self {
            sent: BTreeMap::new(),
            bytes_in_flight: 0,
            largest_acked: None,
            largest_sent: None,
            latest_rtt: None,
            min_rtt: None,
            smoothed_rtt: INITIAL_RTT,
            rtt_variance: INITIAL_RTT / 2,
        }
    }

    pub fn on_packet_sent(
        &mut self,
        packet_number: u64,
        sent_at: Duration,
        bytes: usize,
        ack_eliciting: bool,
    ) -> Result<(), RecoveryError> {
        if bytes == 0 {
            return Err(RecoveryError::InvalidPacketSize);
        }
        if self.sent.contains_key(&packet_number) || self.largest_sent.is_some_and(|largest| packet_number <= largest) {
            return Err(RecoveryError::DuplicatePacketNumber);
        }
        if ack_eliciting {
            self.bytes_in_flight = self.bytes_in_flight.saturating_add(bytes);
        }
        self.largest_sent = Some(packet_number);
        self.sent.insert(packet_number, SentPacket { sent_at, bytes, ack_eliciting });
        Ok(())
    }

    pub fn on_ack_received(
        &mut self,
        ack: &AckFrame,
        now: Duration,
    ) -> Result<RecoveryEvent, RecoveryError> {
        ack.validate().map_err(|_error: AckError| RecoveryError::InvalidAck)?;
        match self.largest_sent {
            Some(largest) if ack.largest_acked <= largest => {}
            _ => return Err(RecoveryError::InvalidAck),
        }
        let mut event = RecoveryEvent {
            acknowledged: Vec::new(),
            lost: Vec::new(),
            acknowledged_bytes: 0,
            lost_bytes: 0,
        };
        self.largest_acked = Some(self.largest_acked.map_or(ack.largest_acked, |old| old.max(ack.largest_acked)));

        let acked_numbers: Vec<u64> = self.sent.keys().copied()
            .filter(|number| ack.ranges.iter().any(|range| *number >= range.start && *number <= range.end))
            .collect();

        let mut rtt_sample = None;
        for number in acked_numbers {
            if let Some(packet) = self.sent.remove(&number) {
                if packet.ack_eliciting {
                    self.bytes_in_flight = self.bytes_in_flight.saturating_sub(packet.bytes);
                    event.acknowledged_bytes = event.acknowledged_bytes.saturating_add(packet.bytes);
                    if rtt_sample.map_or(true, |(sample_number, _)| number > sample_number) {
                        rtt_sample = Some((number, now.saturating_sub(packet.sent_at)));
                    }
                }
                event.acknowledged.push(number);
            }
        }

        if let Some((_, sample)) = rtt_sample {
            self.update_rtt(sample, Duration::from_micros(u64::from(ack.ack_delay_micros)));
        }

        if let Some(largest) = self.largest_acked {
            let loss_delay = self.latest_rtt.unwrap_or(self.smoothed_rtt)
                .max(self.smoothed_rtt)
                .mul_f64(9.0 / 8.0);
            let lost_numbers: Vec<u64> = self.sent.iter()
                .filter_map(|(number, packet)| {
                    let packet_threshold = number.saturating_add(PACKET_THRESHOLD) <= largest;
                    let time_threshold = *number < largest && packet.ack_eliciting && packet.sent_at.saturating_add(loss_delay) <= now;
                    (packet_threshold || time_threshold).then_some(*number)
                })
                .collect();
            for number in lost_numbers {
                if let Some(packet) = self.sent.remove(&number) {
                    if packet.ack_eliciting {
                        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(packet.bytes);
                        event.lost_bytes = event.lost_bytes.saturating_add(packet.bytes);
                    }
                    event.lost.push(number);
                }
            }
        }
        Ok(event)
    }

    fn update_rtt(&mut self, latest: Duration, ack_delay: Duration) {
        self.latest_rtt = Some(latest);
        self.min_rtt = Some(self.min_rtt.map_or(latest, |old| old.min(latest)));
        let adjusted = if latest > self.min_rtt.unwrap_or(latest).saturating_add(ack_delay) {
            latest.saturating_sub(ack_delay.min(MAX_ACK_DELAY))
        } else {
            latest
        };
        let variance_sample = duration_abs_diff(self.smoothed_rtt, adjusted);
        self.rtt_variance = weighted(self.rtt_variance, 3, variance_sample, 1, 4);
        self.smoothed_rtt = weighted(self.smoothed_rtt, 7, adjusted, 1, 8);
    }

    pub fn pto_duration(&self) -> Duration {
        self.smoothed_rtt
            .saturating_add(self.rtt_variance.saturating_mul(4).max(MIN_RTO))
            .saturating_add(MAX_ACK_DELAY)
    }

    pub fn pto_deadline(&self) -> Option<Duration> {
        self.sent.values()
            .filter(|packet| packet.ack_eliciting)
            .map(|packet| packet.sent_at.saturating_add(self.pto_duration()))
            .min()
    }

    pub fn bytes_in_flight(&self) -> usize {
        self.bytes_in_flight
    }

    pub fn outstanding_packets(&self) -> usize {
        self.sent.len()
    }

    pub fn rtt(&self) -> RttSnapshot {
        RttSnapshot {
            latest: self.latest_rtt,
            minimum: self.min_rtt,
            smoothed: self.smoothed_rtt,
            variance: self.rtt_variance,
        }
    }
}

fn weighted(a: Duration, a_weight: u32, b: Duration, b_weight: u32, total: u32) -> Duration {
    let nanos = (a.as_nanos() * u128::from(a_weight) + b.as_nanos() * u128::from(b_weight))
        / u128::from(total);
    Duration::from_nanos(nanos.min(u128::from(u64::MAX)) as u64)
}

fn duration_abs_diff(a: Duration, b: Duration) -> Duration {
    if a >= b { a - b } else { b - a }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ack::AckRange;

    fn ack(largest: u64, ranges: Vec<AckRange>) -> AckFrame {
        AckFrame { largest_acked: largest, ack_delay_micros: 0, ranges }
    }

    #[test]
    fn acknowledgements_release_bytes_and_update_rtt() {
        let mut recovery = LossRecovery::new();
        recovery.on_packet_sent(1, Duration::from_millis(10), 1200, true).unwrap();
        let event = recovery.on_ack_received(&ack(1, vec![AckRange { start: 1, end: 1 }]), Duration::from_millis(90)).unwrap();
        assert_eq!(event.acknowledged, vec![1]);
        assert_eq!(recovery.bytes_in_flight(), 0);
        assert_eq!(recovery.rtt().latest, Some(Duration::from_millis(80)));
    }

    #[test]
    fn packet_threshold_detects_missing_packets() {
        let mut recovery = LossRecovery::new();
        for number in 1..=5 {
            recovery.on_packet_sent(number, Duration::from_millis(0), 1000, true).unwrap();
        }
        let event = recovery.on_ack_received(
            &ack(5, vec![AckRange { start: 4, end: 5 }]),
            Duration::from_millis(10),
        ).unwrap();
        assert_eq!(event.acknowledged, vec![4, 5]);
        assert_eq!(event.lost, vec![1, 2]);
        assert_eq!(recovery.bytes_in_flight(), 1000);
    }

    #[test]
    fn rejects_ack_for_packet_number_never_sent() {
        let mut recovery = LossRecovery::new();
        recovery.on_packet_sent(4, Duration::ZERO, 100, true).unwrap();
        let invalid = ack(99, vec![AckRange { start: 99, end: 99 }]);
        assert_eq!(recovery.on_ack_received(&invalid, Duration::from_millis(5)), Err(RecoveryError::InvalidAck));
    }

    #[test]
    fn pto_deadline_exists_for_ack_eliciting_packets() {
        let mut recovery = LossRecovery::new();
        assert_eq!(recovery.pto_deadline(), None);
        recovery.on_packet_sent(7, Duration::from_secs(2), 500, true).unwrap();
        assert!(recovery.pto_deadline().unwrap() > Duration::from_secs(2));
    }

    #[test]
    fn rejects_duplicate_packet_numbers() {
        let mut recovery = LossRecovery::new();
        recovery.on_packet_sent(1, Duration::ZERO, 10, true).unwrap();
        assert_eq!(
            recovery.on_packet_sent(1, Duration::ZERO, 10, true),
            Err(RecoveryError::DuplicatePacketNumber)
        );
    }
}
