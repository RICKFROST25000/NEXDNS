use thiserror::Error;

pub const PROTOCOL_VERSION: u8 = 1;
pub const MAX_LANES: u16 = 72;
const HEADER_LEN: usize = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    OpenStream = 1,
    StreamData = 2,
    StreamAck = 3,
    CloseStream = 4,
    Datagram = 5,
    Ping = 6,
    Pong = 7,
    WindowUpdate = 8,
}

impl TryFrom<u8> for FrameKind {
    type Error = FrameError;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::OpenStream),
            2 => Ok(Self::StreamData),
            3 => Ok(Self::StreamAck),
            4 => Ok(Self::CloseStream),
            5 => Ok(Self::Datagram),
            6 => Ok(Self::Ping),
            7 => Ok(Self::Pong),
            8 => Ok(Self::WindowUpdate),
            _ => Err(FrameError::UnknownKind(value)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub lane_id: u16,
    pub kind: FrameKind,
    pub sequence: u64,
    pub payload: Vec<u8>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("frame is truncated")]
    Truncated,
    #[error("unsupported protocol version {0}")]
    Version(u8),
    #[error("lane id {0} is outside 0..72")]
    InvalidLane(u16),
    #[error("unknown frame kind {0}")]
    UnknownKind(u8),
    #[error("payload exceeds the 65535 byte wire limit")]
    PayloadTooLarge,
    #[error("frame contains trailing bytes")]
    TrailingBytes,
}

impl Frame {
    pub fn encode(&self) -> Result<Vec<u8>, FrameError> {
        if self.lane_id >= MAX_LANES {
            return Err(FrameError::InvalidLane(self.lane_id));
        }
        let len = u16::try_from(self.payload.len()).map_err(|_| FrameError::PayloadTooLarge)?;
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.push(PROTOCOL_VERSION);
        out.extend_from_slice(&self.lane_id.to_be_bytes());
        out.push(self.kind as u8);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self, FrameError> {
        if input.len() < HEADER_LEN {
            return Err(FrameError::Truncated);
        }
        if input[0] != PROTOCOL_VERSION {
            return Err(FrameError::Version(input[0]));
        }
        let lane_id = u16::from_be_bytes([input[1], input[2]]);
        if lane_id >= MAX_LANES {
            return Err(FrameError::InvalidLane(lane_id));
        }
        let kind = FrameKind::try_from(input[3])?;
        let sequence = u64::from_be_bytes(input[4..12].try_into().expect("fixed slice"));
        let len = u16::from_be_bytes([input[12], input[13]]) as usize;
        if input.len() < HEADER_LEN + len {
            return Err(FrameError::Truncated);
        }
        if input.len() != HEADER_LEN + len {
            return Err(FrameError::TrailingBytes);
        }
        Ok(Self {
            lane_id,
            kind,
            sequence,
            payload: input[HEADER_LEN..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn frame_round_trip() {
        let frame = Frame {
            lane_id: 71,
            kind: FrameKind::StreamData,
            sequence: 42,
            payload: b"hello".to_vec(),
        };
        assert_eq!(Frame::decode(&frame.encode().unwrap()).unwrap(), frame);
    }
    #[test]
    fn rejects_invalid_lane_and_truncation() {
        let frame = Frame {
            lane_id: 72,
            kind: FrameKind::Ping,
            sequence: 0,
            payload: vec![],
        };
        assert_eq!(frame.encode(), Err(FrameError::InvalidLane(72)));
        assert_eq!(Frame::decode(&[1, 0]), Err(FrameError::Truncated));
    }
}
