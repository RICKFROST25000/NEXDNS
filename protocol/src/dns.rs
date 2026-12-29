//! Minimal DNS wire helpers. Parser rejects truncated and malformed questions.

use crate::qname::{decode_qname, encode_qname, QnameError};
use thiserror::Error;

pub const TYPE_TXT: u16 = 16;
pub const CLASS_IN: u16 = 1;
pub const TYPE_OPT: u16 = 41;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DnsError {
    #[error("DNS packet is truncated or malformed")]
    Malformed,
    #[error("unsupported DNS question")]
    UnsupportedQuestion,
    #[error(transparent)]
    Qname(#[from] QnameError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub id: u16,
    pub flags: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
}

pub fn encode_txt_query(id: u16, payload: &[u8], domain: &str) -> Result<Vec<u8>, DnsError> {
    let qname = encode_qname(payload, domain)?;
    let mut packet = Vec::with_capacity(12 + qname.len() + 6 + 11);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes());
    for label in qname.trim_end_matches('.').split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&TYPE_TXT.to_be_bytes());
    packet.extend_from_slice(&CLASS_IN.to_be_bytes());
    packet.push(0);
    packet.extend_from_slice(&TYPE_OPT.to_be_bytes());
    packet.extend_from_slice(&1232u16.to_be_bytes());
    packet.extend_from_slice(&0u32.to_be_bytes());
    packet.extend_from_slice(&0u16.to_be_bytes());
    Ok(packet)
}

pub fn parse_question(packet: &[u8]) -> Result<DnsQuestion, DnsError> {
    if packet.len() < 12 {
        return Err(DnsError::Malformed);
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qd = u16::from_be_bytes([packet[4], packet[5]]);
    if flags & 0x8000 != 0 || qd != 1 {
        return Err(DnsError::UnsupportedQuestion);
    }
    let mut offset = 12usize;
    let mut labels = Vec::new();
    loop {
        let len = *packet.get(offset).ok_or(DnsError::Malformed)? as usize;
        offset += 1;
        if len == 0 {
            break;
        }
        if len > 63 || offset + len > packet.len() {
            return Err(DnsError::Malformed);
        }
        let label =
            std::str::from_utf8(&packet[offset..offset + len]).map_err(|_| DnsError::Malformed)?;
        labels.push(label.to_owned());
        offset += len;
        if labels.iter().map(|part| part.len() + 1).sum::<usize>() > 254 {
            return Err(DnsError::Malformed);
        }
    }
    if offset + 4 > packet.len() {
        return Err(DnsError::Malformed);
    }
    let qtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let qclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    Ok(DnsQuestion {
        id,
        flags,
        qname: format!("{}.", labels.join(".")),
        qtype,
        qclass,
    })
}

pub fn decode_txt_query(packet: &[u8], domain: &str) -> Result<(DnsQuestion, Vec<u8>), DnsError> {
    let question = parse_question(packet)?;
    if question.qtype != TYPE_TXT || question.qclass != CLASS_IN {
        return Err(DnsError::UnsupportedQuestion);
    }
    let payload = decode_qname(&question.qname, domain)?;
    Ok((question, payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn txt_query_round_trip() {
        let query = encode_txt_query(0x1234, b"test payload", "nex.example").unwrap();
        let (question, payload) = decode_txt_query(&query, "nex.example").unwrap();
        assert_eq!(question.id, 0x1234);
        assert_eq!(payload, b"test payload");
        assert_eq!(question.qtype, TYPE_TXT);
    }
    #[test]
    fn rejects_short_packet() {
        assert_eq!(parse_question(&[0; 8]), Err(DnsError::Malformed));
    }
}
