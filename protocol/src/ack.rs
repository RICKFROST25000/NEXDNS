//! Selective acknowledgement ranges for NEXDNS.
//!
//! The encoding is NEXDNS-specific and is inspired by QUIC ACK ranges. It is
//! not QUIC wire format. Ranges are ordered from highest packet number to
//! lowest and must not overlap.

use thiserror::Error;

pub const MAX_ACK_RANGES: usize = 32;
const ACK_HEADER_LEN: usize = 13;
const RANGE_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckRange {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckFrame {
    pub largest_acked: u64,
    pub ack_delay_micros: u32,
    pub ranges: Vec<AckRange>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AckError {
    #[error("ACK frame is truncated or has an invalid length")]
    Malformed,
    #[error("ACK frame contains too many ranges")]
    TooManyRanges,
    #[error("ACK ranges are invalid, overlapping, or out of order")]
    InvalidRanges,
}

impl AckFrame {
    pub fn validate(&self) -> Result<(), AckError> {
        if self.ranges.is_empty() {
            return Err(AckError::InvalidRanges);
        }
        if self.ranges.len() > MAX_ACK_RANGES {
            return Err(AckError::TooManyRanges);
        }
        if self.ranges[0].end != self.largest_acked {
            return Err(AckError::InvalidRanges);
        }
        for range in &self.ranges {
            if range.start > range.end {
                return Err(AckError::InvalidRanges);
            }
        }
        for pair in self.ranges.windows(2) {
            if pair[0].start <= pair[1].end {
                return Err(AckError::InvalidRanges);
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, AckError> {
        self.validate()?;
        let mut out = Vec::with_capacity(ACK_HEADER_LEN + self.ranges.len() * RANGE_LEN);
        out.extend_from_slice(&self.largest_acked.to_be_bytes());
        out.extend_from_slice(&self.ack_delay_micros.to_be_bytes());
        out.push(self.ranges.len() as u8);
        for range in &self.ranges {
            out.extend_from_slice(&range.start.to_be_bytes());
            out.extend_from_slice(&range.end.to_be_bytes());
        }
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self, AckError> {
        if input.len() < ACK_HEADER_LEN {
            return Err(AckError::Malformed);
        }
        let count = input[12] as usize;
        if count == 0 {
            return Err(AckError::InvalidRanges);
        }
        if count > MAX_ACK_RANGES {
            return Err(AckError::TooManyRanges);
        }
        let expected = ACK_HEADER_LEN + count * RANGE_LEN;
        if input.len() != expected {
            return Err(AckError::Malformed);
        }
        let largest_acked = u64::from_be_bytes(input[0..8].try_into().map_err(|_| AckError::Malformed)?);
        let ack_delay_micros = u32::from_be_bytes(input[8..12].try_into().map_err(|_| AckError::Malformed)?);
        let mut ranges = Vec::with_capacity(count);
        let mut offset = ACK_HEADER_LEN;
        for _ in 0..count {
            let start = u64::from_be_bytes(input[offset..offset + 8].try_into().map_err(|_| AckError::Malformed)?);
            let end = u64::from_be_bytes(input[offset + 8..offset + 16].try_into().map_err(|_| AckError::Malformed)?);
            ranges.push(AckRange { start, end });
            offset += RANGE_LEN;
        }
        let frame = Self { largest_acked, ack_delay_micros, ranges };
        frame.validate()?;
        Ok(frame)
    }
}

/// Tracks received packet numbers and emits bounded, descending ACK ranges.
#[derive(Debug, Default)]
pub struct AckTracker {
    received: std::collections::BTreeSet<u64>,
}

impl AckTracker {
    pub fn record(&mut self, packet_number: u64) {
        self.received.insert(packet_number);
        while self.received.len() > 4096 {
            if let Some(oldest) = self.received.first().copied() {
                self.received.remove(&oldest);
            }
        }
    }

    pub fn build(&self, ack_delay_micros: u32) -> Option<AckFrame> {
        let mut iter = self.received.iter().rev().copied();
        let largest = iter.next()?;
        let mut ranges = Vec::new();
        let mut current = AckRange { start: largest, end: largest };
        for number in iter {
            if current.start.checked_sub(1) == Some(number) {
                current.start = number;
            } else {
                ranges.push(current);
                if ranges.len() == MAX_ACK_RANGES {
                    break;
                }
                current = AckRange { start: number, end: number };
            }
        }
        if ranges.len() < MAX_ACK_RANGES {
            ranges.push(current);
        }
        Some(AckFrame { largest_acked: largest, ack_delay_micros, ranges })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ack_frame_round_trip_with_gaps() {
        let frame = AckFrame {
            largest_acked: 105,
            ack_delay_micros: 250,
            ranges: vec![
                AckRange { start: 103, end: 105 },
                AckRange { start: 98, end: 100 },
                AckRange { start: 90, end: 94 },
            ],
        };
        assert_eq!(AckFrame::decode(&frame.encode().unwrap()).unwrap(), frame);
    }

    #[test]
    fn tracker_builds_descending_ranges() {
        let mut tracker = AckTracker::default();
        for n in [10, 11, 12, 15, 16, 20] {
            tracker.record(n);
        }
        let ack = tracker.build(0).unwrap();
        assert_eq!(ack.largest_acked, 20);
        assert_eq!(ack.ranges, vec![
            AckRange { start: 20, end: 20 },
            AckRange { start: 15, end: 16 },
            AckRange { start: 10, end: 12 },
        ]);
    }

    #[test]
    fn rejects_overlapping_and_truncated_ranges() {
        let bad = AckFrame {
            largest_acked: 10,
            ack_delay_micros: 0,
            ranges: vec![AckRange { start: 8, end: 10 }, AckRange { start: 9, end: 9 }],
        };
        assert_eq!(bad.encode(), Err(AckError::InvalidRanges));
        assert_eq!(AckFrame::decode(&[0; 13]), Err(AckError::InvalidRanges));
    }
}
