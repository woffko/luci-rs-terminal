//! Binary-safe bounded terminal wire frames.
//!
//! Frame layout (both raw WebSocket binary payload and length-prefixed Unix stream):
//! - `0x00` + raw bytes: terminal I/O (`stdin` client->daemon, `stdout` daemon->client)
//! - `0x01` + JSON `{"cols":120,"rows":36}`: resize (validated `10..=500` x `5..=200`)
//! - `0x02` + 1 byte (`0x00` resume / `0x01` pause): flow control backpressure
//! - `0x03` + JSON `StatusEvent`: server status notifications
//! - `0x04` + JSON `ControlMessage`: internal Unix-socket control/handshake messages

use crate::profile::{Profile, TerminationReason};
use crate::{ProtoError, MAX_COLS, MAX_FRAME_BYTES, MAX_ROWS, MIN_COLS, MIN_ROWS};
use serde::{Deserialize, Serialize};

pub const TAG_DATA: u8 = 0x00;
pub const TAG_RESIZE: u8 = 0x01;
pub const TAG_FLOW_CONTROL: u8 = 0x02;
pub const TAG_STATUS: u8 = 0x03;
pub const TAG_CONTROL: u8 = 0x04;

/// Validated terminal dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResizePayload {
    pub cols: u16,
    pub rows: u16,
}

impl ResizePayload {
    /// Creates a validated resize payload, failing if out of bounds.
    pub fn new(cols: u16, rows: u16) -> Result<Self, ProtoError> {
        let p = Self { cols, rows };
        p.validate()?;
        Ok(p)
    }

    /// Creates a resize payload clamped into the safe `[MIN..=MAX]` bounds.
    #[must_use]
    pub fn clamped(cols: u16, rows: u16) -> Self {
        Self {
            cols: cols.clamp(MIN_COLS, MAX_COLS),
            rows: rows.clamp(MIN_ROWS, MAX_ROWS),
        }
    }

    /// Validates that dimensions lie within the protocol safety bounds.
    pub fn validate(&self) -> Result<(), ProtoError> {
        if !(MIN_COLS..=MAX_COLS).contains(&self.cols)
            || !(MIN_ROWS..=MAX_ROWS).contains(&self.rows)
        {
            return Err(ProtoError::InvalidDimensions {
                cols: self.cols,
                rows: self.rows,
            });
        }
        Ok(())
    }
}

impl Default for ResizePayload {
    fn default() -> Self {
        Self { cols: 80, rows: 24 }
    }
}

/// Flow-control state sent from client/proxy to daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowState {
    Resume,
    Pause,
}

/// Server-to-client status events (`0x03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum StatusEvent {
    Ready {
        terminal_id: String,
        profile: Profile,
        idle_timeout_secs: u64,
        max_lifetime_secs: u64,
        stdin_only_idle: bool,
    },
    IdleWarning {
        remaining_secs: u64,
    },
    Closing {
        reason: TerminationReason,
        #[serde(skip_serializing_if = "Option::is_none")]
        exit_code: Option<i32>,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Internal control/handshake messages (`0x04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlMessage {
    /// Client/gateway initiates a terminal session using a broker-signed ticket.
    OpenSession {
        ticket: String,
        #[serde(default)]
        cols: Option<u16>,
        #[serde(default)]
        rows: Option<u16>,
    },
    /// Broker (or gateway forwarding a broker-signed notice) revokes all active
    /// terminal sessions bound to a WebUI `session_id`.
    RevokeSession { signed_revoke: String },
    /// Operator explicitly terminates the current terminal session.
    KillSession,
    /// Daemon confirms session startup.
    SessionOpened {
        terminal_id: String,
        profile: Profile,
        idle_timeout_secs: u64,
        max_lifetime_secs: u64,
    },
    /// Daemon confirms revocation handling.
    Revoked {
        session_id: String,
        killed_count: usize,
    },
    /// Control-plane error before/during session setup.
    Error { code: String, message: String },
}

/// Decoded wire frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Data(Vec<u8>),
    Resize(ResizePayload),
    FlowControl(FlowState),
    Status(StatusEvent),
    Control(ControlMessage),
}

impl Frame {
    /// Encodes this frame into its single-tag + payload representation.
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let (tag, payload) = match self {
            Self::Data(bytes) => {
                if bytes.len() > MAX_FRAME_BYTES {
                    return Err(ProtoError::FrameTooLarge { size: bytes.len() });
                }
                let mut out = Vec::with_capacity(1 + bytes.len());
                out.push(TAG_DATA);
                out.extend_from_slice(bytes);
                return Ok(out);
            }
            Self::Resize(r) => {
                r.validate()?;
                (TAG_RESIZE, serde_json::to_vec(r)?)
            }
            Self::FlowControl(state) => {
                let byte = match state {
                    FlowState::Resume => 0x00,
                    FlowState::Pause => 0x01,
                };
                return Ok(vec![TAG_FLOW_CONTROL, byte]);
            }
            Self::Status(ev) => (TAG_STATUS, serde_json::to_vec(ev)?),
            Self::Control(ctrl) => (TAG_CONTROL, serde_json::to_vec(ctrl)?),
        };

        if payload.len() > MAX_FRAME_BYTES {
            return Err(ProtoError::FrameTooLarge {
                size: payload.len(),
            });
        }
        let mut out = Vec::with_capacity(1 + payload.len());
        out.push(tag);
        out.extend_from_slice(&payload);
        Ok(out)
    }

    /// Decodes and validates a raw single-tag + payload slice.
    pub fn decode(raw: &[u8]) -> Result<Self, ProtoError> {
        let Some((&tag, payload)) = raw.split_first() else {
            return Err(ProtoError::EmptyFrame);
        };
        if payload.len() > MAX_FRAME_BYTES {
            return Err(ProtoError::FrameTooLarge {
                size: payload.len(),
            });
        }
        match tag {
            TAG_DATA => Ok(Self::Data(payload.to_vec())),
            TAG_RESIZE => {
                let resize: ResizePayload = serde_json::from_slice(payload)?;
                resize.validate()?;
                Ok(Self::Resize(resize))
            }
            TAG_FLOW_CONTROL => match payload {
                [0x00] => Ok(Self::FlowControl(FlowState::Resume)),
                [0x01] => Ok(Self::FlowControl(FlowState::Pause)),
                _ => Err(ProtoError::InvalidFlowControl),
            },
            TAG_STATUS => Ok(Self::Status(serde_json::from_slice(payload)?)),
            TAG_CONTROL => Ok(Self::Control(serde_json::from_slice(payload)?)),
            _ => Err(ProtoError::UnknownTag { tag }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_data_resize_flow_status_control() {
        let frames = [
            Frame::Data(b"ls -la\n\x00\xff".to_vec()),
            Frame::Resize(ResizePayload::new(120, 36).expect("valid")),
            Frame::FlowControl(FlowState::Pause),
            Frame::FlowControl(FlowState::Resume),
            Frame::Status(StatusEvent::Ready {
                terminal_id: "term-1".into(),
                profile: Profile::Diagnostics,
                idle_timeout_secs: 1200,
                max_lifetime_secs: 14400,
                stdin_only_idle: false,
            }),
            Frame::Status(StatusEvent::Closing {
                reason: TerminationReason::IdleTimeout,
                exit_code: Some(0),
            }),
            Frame::Control(ControlMessage::OpenSession {
                ticket: "abc.def".into(),
                cols: Some(100),
                rows: Some(30),
            }),
        ];

        for frame in frames {
            let encoded = frame.encode().expect("encode");
            let decoded = Frame::decode(&encoded).expect("decode");
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn rejects_invalid_frames() {
        assert!(matches!(Frame::decode(&[]), Err(ProtoError::EmptyFrame)));
        assert!(matches!(
            Frame::decode(&[0x99, 0x00]),
            Err(ProtoError::UnknownTag { tag: 0x99 })
        ));
        assert!(matches!(
            Frame::decode(&[TAG_FLOW_CONTROL, 0x02]),
            Err(ProtoError::InvalidFlowControl)
        ));
        assert!(matches!(
            Frame::decode(&[TAG_FLOW_CONTROL]),
            Err(ProtoError::InvalidFlowControl)
        ));

        let bad_resize = [TAG_RESIZE]
            .into_iter()
            .chain(br#"{"cols":999,"rows":24}"#.iter().copied())
            .collect::<Vec<_>>();
        assert!(matches!(
            Frame::decode(&bad_resize),
            Err(ProtoError::InvalidDimensions { cols: 999, .. })
        ));

        let mut oversized = vec![TAG_DATA];
        oversized.resize(MAX_FRAME_BYTES + 2, b'a');
        assert!(matches!(
            Frame::decode(&oversized),
            Err(ProtoError::FrameTooLarge { .. })
        ));
    }
}
