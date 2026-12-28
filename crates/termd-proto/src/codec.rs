//! Length-prefixed async framing for Unix domain socket streams.
//!
//! Wire format: 4-byte big-endian unsigned length `N` (`1..=MAX_FRAME_BYTES + 1`)
//! followed by `N` bytes of encoded [`Frame`].

use crate::frame::Frame;
use crate::{ProtoError, MAX_FRAME_BYTES};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum encoded byte length on the wire (1 tag byte + `MAX_FRAME_BYTES`).
pub const MAX_WIRE_FRAME_BYTES: usize = MAX_FRAME_BYTES + 1;

/// Reads a single length-prefixed [`Frame`] from an async stream.
///
/// Returns `Ok(None)` on a clean EOF at a frame boundary.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Frame>, ProtoError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(ProtoError::Io(err)),
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return Err(ProtoError::EmptyFrame);
    }
    if len > MAX_WIRE_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge {
            size: len.saturating_sub(1),
        });
    }

    let mut payload = vec![0u8; len];
    match reader.read_exact(&mut payload).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(ProtoError::UnexpectedEof);
        }
        Err(err) => return Err(ProtoError::Io(err)),
    }

    Frame::decode(&payload).map(Some)
}

/// Writes a single length-prefixed [`Frame`] to an async stream and flushes it.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
) -> Result<(), ProtoError> {
    let encoded = frame.encode()?;
    let len = u32::try_from(encoded.len()).map_err(|_| ProtoError::FrameTooLarge {
        size: encoded.len(),
    })?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{FlowState, ResizePayload};

    #[tokio::test]
    async fn roundtrip_over_duplex_stream() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let sent = [
            Frame::Data(b"hello world".to_vec()),
            Frame::Resize(ResizePayload::new(100, 40).expect("valid")),
            Frame::FlowControl(FlowState::Pause),
        ];

        for frame in &sent {
            write_frame(&mut client, frame).await.expect("write");
        }
        drop(client);

        let mut received = Vec::new();
        while let Some(frame) = read_frame(&mut server).await.expect("read") {
            received.push(frame);
        }
        assert_eq!(received, sent);
    }

    #[tokio::test]
    async fn rejects_oversized_length_prefix_without_allocating() {
        let (mut client, mut server) = tokio::io::duplex(64);
        let huge_len = (MAX_WIRE_FRAME_BYTES as u32) + 1;
        client
            .write_all(&huge_len.to_be_bytes())
            .await
            .expect("write");
        let err = read_frame(&mut server).await.expect_err("must fail");
        assert!(matches!(err, ProtoError::FrameTooLarge { .. }));
    }
}
