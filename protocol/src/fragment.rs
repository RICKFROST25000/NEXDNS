//! Bounded fragmentation and reassembly for NEXDNS transport messages.
//!
//! Fragment metadata is authenticated only when the caller places the encoded
//! fragment inside an authenticated frame. Do not expose unauthenticated
//! reassembly to untrusted peers without rate and memory limits.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use thiserror::Error;

const MAGIC: [u8; 2] = *b"NX";
const VERSION: u8 = 1;
pub const FRAGMENT_HEADER_LEN: usize = 16;
pub const DEFAULT_MAX_PACKET_SIZE: usize = 1024 * 1024;
pub const DEFAULT_MAX_FRAGMENTS: usize = 4096;
pub const DEFAULT_MAX_INFLIGHT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FragmentError {
    #[error("fragment payload size is too small")]
    PayloadTooSmall,
    #[error("packet exceeds configured fragmentation limits")]
    PacketTooLarge,
    #[error("fragment is malformed or has inconsistent metadata")]
    Malformed,
    #[error("reassembly memory limit reached")]
    Capacity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fragment {
    pub packet_id: u32,
    pub index: u16,
    pub count: u16,
    pub total_len: u32,
    pub payload: Vec<u8>,
}

impl Fragment {
    pub fn encode(&self) -> Result<Vec<u8>, FragmentError> {
        if self.count == 0
            || self.index >= self.count
            || self.total_len == 0
            || self.payload.is_empty()
            || self.payload.len() > u16::MAX as usize
        {
            return Err(FragmentError::Malformed);
        }
        let mut out = Vec::with_capacity(FRAGMENT_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        out.push(0);
        out.extend_from_slice(&self.packet_id.to_be_bytes());
        out.extend_from_slice(&self.index.to_be_bytes());
        out.extend_from_slice(&self.count.to_be_bytes());
        out.extend_from_slice(&self.total_len.to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self, FragmentError> {
        if input.len() <= FRAGMENT_HEADER_LEN
            || input[..2] != MAGIC
            || input[2] != VERSION
            || input[3] != 0
        {
            return Err(FragmentError::Malformed);
        }
        let packet_id = u32::from_be_bytes(
            input[4..8]
                .try_into()
                .map_err(|_| FragmentError::Malformed)?,
        );
        let index = u16::from_be_bytes(
            input[8..10]
                .try_into()
                .map_err(|_| FragmentError::Malformed)?,
        );
        let count = u16::from_be_bytes(
            input[10..12]
                .try_into()
                .map_err(|_| FragmentError::Malformed)?,
        );
        let total_len = u32::from_be_bytes(
            input[12..16]
                .try_into()
                .map_err(|_| FragmentError::Malformed)?,
        );
        if count == 0 || index >= count || total_len == 0 {
            return Err(FragmentError::Malformed);
        }
        Ok(Self {
            packet_id,
            index,
            count,
            total_len,
            payload: input[FRAGMENT_HEADER_LEN..].to_vec(),
        })
    }
}

pub fn fragment_packet(
    packet_id: u32,
    packet: &[u8],
    max_fragment_wire_size: usize,
) -> Result<Vec<Vec<u8>>, FragmentError> {
    if packet.is_empty() || packet.len() > DEFAULT_MAX_PACKET_SIZE {
        return Err(FragmentError::PacketTooLarge);
    }
    let chunk_size = max_fragment_wire_size
        .checked_sub(FRAGMENT_HEADER_LEN)
        .filter(|size| *size > 0)
        .ok_or(FragmentError::PayloadTooSmall)?;
    let count = packet.len().div_ceil(chunk_size);
    if count > DEFAULT_MAX_FRAGMENTS || count > u16::MAX as usize {
        return Err(FragmentError::PacketTooLarge);
    }
    packet
        .chunks(chunk_size)
        .enumerate()
        .map(|(index, chunk)| {
            Fragment {
                packet_id,
                index: index as u16,
                count: count as u16,
                total_len: packet.len() as u32,
                payload: chunk.to_vec(),
            }
            .encode()
        })
        .collect()
}

#[derive(Debug)]
struct PartialPacket {
    count: u16,
    total_len: usize,
    chunks: Vec<Option<Vec<u8>>>,
    received_bytes: usize,
    expires_at: Instant,
}

#[derive(Debug)]
pub struct Reassembler {
    packets: BTreeMap<u32, PartialPacket>,
    inflight_bytes: usize,
    max_packet_size: usize,
    max_fragments: usize,
    max_inflight_bytes: usize,
    timeout: Duration,
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new(
            DEFAULT_MAX_PACKET_SIZE,
            DEFAULT_MAX_FRAGMENTS,
            DEFAULT_MAX_INFLIGHT_BYTES,
            Duration::from_secs(15),
        )
    }
}

impl Reassembler {
    pub fn new(
        max_packet_size: usize,
        max_fragments: usize,
        max_inflight_bytes: usize,
        timeout: Duration,
    ) -> Self {
        Self {
            packets: BTreeMap::new(),
            inflight_bytes: 0,
            max_packet_size,
            max_fragments,
            max_inflight_bytes,
            timeout,
        }
    }

    pub fn push(&mut self, wire: &[u8], now: Instant) -> Result<Option<Vec<u8>>, FragmentError> {
        self.expire(now);
        let fragment = Fragment::decode(wire)?;
        let total_len = fragment.total_len as usize;
        if total_len > self.max_packet_size
            || fragment.count as usize > self.max_fragments
            || fragment.payload.len() > total_len
        {
            return Err(FragmentError::PacketTooLarge);
        }

        if !self.packets.contains_key(&fragment.packet_id) {
            if self.inflight_bytes.saturating_add(total_len) > self.max_inflight_bytes {
                return Err(FragmentError::Capacity);
            }
            self.inflight_bytes += total_len;
            self.packets.insert(
                fragment.packet_id,
                PartialPacket {
                    count: fragment.count,
                    total_len,
                    chunks: vec![None; fragment.count as usize],
                    received_bytes: 0,
                    expires_at: now + self.timeout,
                },
            );
        }

        let partial = self
            .packets
            .get_mut(&fragment.packet_id)
            .expect("inserted above");
        if partial.count != fragment.count || partial.total_len != total_len {
            return Err(FragmentError::Malformed);
        }
        let slot = &mut partial.chunks[fragment.index as usize];
        if let Some(existing) = slot {
            if existing != &fragment.payload {
                return Err(FragmentError::Malformed);
            }
            return Ok(None);
        }
        partial.received_bytes = partial
            .received_bytes
            .saturating_add(fragment.payload.len());
        if partial.received_bytes > partial.total_len {
            return Err(FragmentError::Malformed);
        }
        *slot = Some(fragment.payload);

        if partial.chunks.iter().all(Option::is_some) {
            if partial.received_bytes != partial.total_len {
                return Err(FragmentError::Malformed);
            }
            let complete = self
                .packets
                .remove(&fragment.packet_id)
                .expect("complete packet exists");
            self.inflight_bytes = self.inflight_bytes.saturating_sub(complete.total_len);
            let mut output = Vec::with_capacity(complete.total_len);
            for chunk in complete.chunks {
                output.extend_from_slice(chunk.as_deref().expect("all chunks present"));
            }
            return Ok(Some(output));
        }
        Ok(None)
    }

    pub fn expire(&mut self, now: Instant) {
        let expired: Vec<u32> = self
            .packets
            .iter()
            .filter_map(|(id, packet)| (packet.expires_at <= now).then_some(*id))
            .collect();
        for id in expired {
            if let Some(packet) = self.packets.remove(&id) {
                self.inflight_bytes = self.inflight_bytes.saturating_sub(packet.total_len);
            }
        }
    }

    pub fn inflight_bytes(&self) -> usize {
        self.inflight_bytes
    }
    pub fn pending_packets(&self) -> usize {
        self.packets.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragments_reassemble_out_of_order() {
        let original = b"fragment this payload across multiple DNS exchanges";
        let wires = fragment_packet(42, original, 24).unwrap();
        let now = Instant::now();
        let mut reassembler = Reassembler::default();
        let mut result = None;
        for wire in wires.iter().rev() {
            if let Some(packet) = reassembler.push(wire, now).unwrap() {
                result = Some(packet);
            }
        }
        assert_eq!(result.unwrap(), original);
        assert_eq!(reassembler.inflight_bytes(), 0);
    }

    #[test]
    fn duplicate_fragment_is_ignored() {
        let wires = fragment_packet(7, b"abcdefgh", 20).unwrap();
        let now = Instant::now();
        let mut reassembler = Reassembler::default();
        assert_eq!(reassembler.push(&wires[0], now).unwrap(), None);
        assert_eq!(reassembler.push(&wires[0], now).unwrap(), None);
        assert_eq!(reassembler.pending_packets(), 1);
    }

    #[test]
    fn enforces_memory_and_expires_partial_packets() {
        let wires = fragment_packet(9, b"abcdefgh", 20).unwrap();
        let now = Instant::now();
        let mut reassembler = Reassembler::new(1024, 16, 4, Duration::from_secs(1));
        assert_eq!(
            reassembler.push(&wires[0], now),
            Err(FragmentError::Capacity)
        );
        let mut reassembler = Reassembler::new(1024, 16, 1024, Duration::from_secs(1));
        reassembler.push(&wires[0], now).unwrap();
        reassembler.expire(now + Duration::from_secs(2));
        assert_eq!(reassembler.pending_packets(), 0);
        assert_eq!(reassembler.inflight_bytes(), 0);
    }

    #[test]
    fn rejects_inconsistent_or_invalid_fragments() {
        let mut wire = fragment_packet(1, b"abcdefgh", 20).unwrap().remove(0);
        wire[2] = 9;
        assert_eq!(Fragment::decode(&wire), Err(FragmentError::Malformed));
    }
}
