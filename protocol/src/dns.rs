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
    #[error("unsupported DNS question or response")]
    UnsupportedQuestion,
    #[error("DNS response exceeds the configured UDP payload limit")]
    ResponseTooLarge,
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

/// Build a one-answer TXT response for a validated NEXDNS TXT query.
/// TXT RDATA is encoded as one or more DNS character-strings, each <= 255 bytes.
/// Large tunnel messages must be fragmented before calling this function.
pub fn build_txt_response(
    query_packet: &[u8],
    payload: &[u8],
    max_udp_payload: usize,
) -> Result<Vec<u8>, DnsError> {
    if !(512..=u16::MAX as usize).contains(&max_udp_payload) {
        return Err(DnsError::ResponseTooLarge);
    }
    let question = parse_question(query_packet)?;
    if question.qtype != TYPE_TXT || question.qclass != CLASS_IN {
        return Err(DnsError::UnsupportedQuestion);
    }
    let mut offset = 12usize;
    loop {
        let len = *query_packet.get(offset).ok_or(DnsError::Malformed)? as usize;
        offset += 1;
        if len == 0 {
            break;
        }
        if len > 63
            || offset
                .checked_add(len)
                .filter(|end| *end <= query_packet.len())
                .is_none()
        {
            return Err(DnsError::Malformed);
        }
        offset += len;
    }
    if offset + 4 > query_packet.len() {
        return Err(DnsError::Malformed);
    }
    let question_end = offset + 4;
    let mut rdata = Vec::with_capacity(payload.len() + payload.len().div_ceil(255));
    if payload.is_empty() {
        rdata.push(0);
    } else {
        for chunk in payload.chunks(255) {
            rdata.push(chunk.len() as u8);
            rdata.extend_from_slice(chunk);
        }
    }
    if rdata.len() > u16::MAX as usize {
        return Err(DnsError::ResponseTooLarge);
    }

    let mut response = Vec::with_capacity(question_end + 12 + rdata.len());
    response.extend_from_slice(&question.id.to_be_bytes());
    let flags = 0x8000 | (question.flags & 0x0100) | 0x0080;
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes());
    response.extend_from_slice(&query_packet[12..question_end]);
    response.extend_from_slice(&0xC00Cu16.to_be_bytes());
    response.extend_from_slice(&TYPE_TXT.to_be_bytes());
    response.extend_from_slice(&CLASS_IN.to_be_bytes());
    response.extend_from_slice(&0u32.to_be_bytes());
    response.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    response.extend_from_slice(&rdata);
    if response.len() > max_udp_payload {
        return Err(DnsError::ResponseTooLarge);
    }
    Ok(response)
}

/// Validate and decode a NEXDNS TXT response. This deliberately accepts only
/// the simple response shape emitted by build_txt_response.
pub fn decode_txt_response(
    packet: &[u8],
    expected_id: u16,
    expected_qname: &str,
) -> Result<Vec<u8>, DnsError> {
    if packet.len() < 12 {
        return Err(DnsError::Malformed);
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let qd = u16::from_be_bytes([packet[4], packet[5]]);
    let an = u16::from_be_bytes([packet[6], packet[7]]);
    let ns = u16::from_be_bytes([packet[8], packet[9]]);
    let ar = u16::from_be_bytes([packet[10], packet[11]]);
    if id != expected_id
        || flags & 0x8000 == 0
        || flags & 0x000F != 0
        || qd != 1
        || an != 1
        || ns != 0
        || ar != 0
    {
        return Err(DnsError::UnsupportedQuestion);
    }

    let mut question_packet = packet.to_vec();
    question_packet[2] &= 0x7F; // parse_question validates query-shaped headers.
    let question = parse_question(&question_packet)?;
    if !question.qname.eq_ignore_ascii_case(expected_qname)
        || question.qtype != TYPE_TXT
        || question.qclass != CLASS_IN
    {
        return Err(DnsError::UnsupportedQuestion);
    }

    let mut offset = 12usize;
    loop {
        let len = *packet.get(offset).ok_or(DnsError::Malformed)? as usize;
        offset += 1;
        if len == 0 {
            break;
        }
        if len > 63
            || offset
                .checked_add(len)
                .filter(|end| *end <= packet.len())
                .is_none()
        {
            return Err(DnsError::Malformed);
        }
        offset += len;
    }
    offset = offset
        .checked_add(4)
        .filter(|end| *end <= packet.len())
        .ok_or(DnsError::Malformed)?;
    if offset + 2 > packet.len() || packet[offset] != 0xC0 || packet[offset + 1] != 0x0C {
        return Err(DnsError::Malformed);
    }
    offset += 2;
    if offset + 10 > packet.len() {
        return Err(DnsError::Malformed);
    }
    let rr_type = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let rr_class = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
    let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
    offset += 10;
    let end = offset
        .checked_add(rdlength)
        .filter(|end| *end == packet.len())
        .ok_or(DnsError::Malformed)?;
    if rr_type != TYPE_TXT || rr_class != CLASS_IN {
        return Err(DnsError::UnsupportedQuestion);
    }
    let mut payload = Vec::new();
    while offset < end {
        let len = packet[offset] as usize;
        offset += 1;
        let next = offset
            .checked_add(len)
            .filter(|next| *next <= end)
            .ok_or(DnsError::Malformed)?;
        payload.extend_from_slice(&packet[offset..next]);
        offset = next;
    }
    Ok(payload)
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
    fn txt_response_round_trip_and_size_limit() {
        let query = encode_txt_query(0x4567, b"request", "nex.example").unwrap();
        let qname = parse_question(&query).unwrap().qname;
        let payload = vec![0x5a; 600];
        let response = build_txt_response(&query, &payload, 1232).unwrap();
        assert_eq!(
            decode_txt_response(&response, 0x4567, &qname).unwrap(),
            payload
        );
        assert_eq!(
            build_txt_response(&query, &vec![0; 1200], 512),
            Err(DnsError::ResponseTooLarge)
        );
    }

    #[test]
    fn rejects_wrong_response_transaction_id() {
        let query = encode_txt_query(7, b"q", "nex.example").unwrap();
        let qname = parse_question(&query).unwrap().qname;
        let response = build_txt_response(&query, b"reply", 1232).unwrap();
        assert_eq!(
            decode_txt_response(&response, 8, &qname),
            Err(DnsError::UnsupportedQuestion)
        );
    }

    #[test]
    fn rejects_short_packet() {
        assert_eq!(parse_question(&[0; 8]), Err(DnsError::Malformed));
    }
}
