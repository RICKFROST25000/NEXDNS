//! DNS QNAME payload encoding using unpadded RFC 4648 Base32.
//! This is an NEXDNS codec, not a Slipstream wire-compatibility promise.

use thiserror::Error;
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum QnameError {
    #[error("domain is empty or invalid")]
    InvalidDomain,
    #[error("DNS name exceeds 255 octets")]
    NameTooLong,
    #[error("invalid Base32 character or length")]
    InvalidBase32,
    #[error("QNAME does not end in the configured domain")]
    DomainMismatch,
}

pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let (mut buffer, mut bits) = (0u32, 0u8);
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(input: &str) -> Result<Vec<u8>, QnameError> {
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let (mut buffer, mut bits) = (0u32, 0u8);
    for byte in input.bytes() {
        let upper = byte.to_ascii_uppercase();
        let value = match upper {
            b'A'..=b'Z' => upper - b'A',
            b'2'..=b'7' => upper - b'2' + 26,
            _ => return Err(QnameError::InvalidBase32),
        };
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    if !matches!(input.len() % 8, 0 | 2 | 4 | 5 | 7) {
        return Err(QnameError::InvalidBase32);
    }
    if bits > 0 && (buffer & ((1u32 << bits) - 1)) != 0 {
        return Err(QnameError::InvalidBase32);
    }
    Ok(out)
}

fn labels(domain: &str) -> Result<Vec<&str>, QnameError> {
    let value = domain.trim_end_matches('.');
    if value.is_empty() {
        return Err(QnameError::InvalidDomain);
    }
    let parts: Vec<_> = value.split('.').collect();
    if parts
        .iter()
        .any(|part| part.is_empty() || part.len() > 63 || !part.is_ascii())
    {
        return Err(QnameError::InvalidDomain);
    }
    Ok(parts)
}

pub fn encode_qname(payload: &[u8], domain: &str) -> Result<String, QnameError> {
    let suffix = labels(domain)?;
    let encoded = base32_encode(payload);
    let mut parts: Vec<String> = encoded
        .as_bytes()
        .chunks(50)
        .map(|chunk| {
            std::str::from_utf8(chunk)
                .expect("Base32 is ASCII")
                .to_owned()
        })
        .collect();
    parts.extend(suffix.into_iter().map(str::to_owned));
    let wire_len: usize = parts.iter().map(|part| part.len() + 1).sum::<usize>() + 1;
    if wire_len > 255 {
        return Err(QnameError::NameTooLong);
    }
    Ok(format!("{}.", parts.join(".")))
}

pub fn decode_qname(qname: &str, domain: &str) -> Result<Vec<u8>, QnameError> {
    let mut parts = labels(qname)?;
    let suffix = labels(domain)?;
    if parts.len() < suffix.len() {
        return Err(QnameError::DomainMismatch);
    }
    let start = parts.len() - suffix.len();
    if !parts[start..]
        .iter()
        .zip(suffix.iter())
        .all(|(a, b)| a.eq_ignore_ascii_case(b))
    {
        return Err(QnameError::DomainMismatch);
    }
    let payload = parts.drain(..start).collect::<Vec<_>>().join("");
    base32_decode(&payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn qname_round_trip_and_domain_check() {
        let data = b"NEXDNS payload";
        let name = encode_qname(data, "tunnel.example").unwrap();
        assert_eq!(decode_qname(&name, "TUNNEL.example").unwrap(), data);
        assert_eq!(
            decode_qname(&name, "other.example"),
            Err(QnameError::DomainMismatch)
        );
    }
    #[test]
    fn base32_vectors() {
        assert_eq!(base32_encode(b"foo"), "MZXW6");
        assert_eq!(base32_decode("mzxw6").unwrap(), b"foo");
    }
}
