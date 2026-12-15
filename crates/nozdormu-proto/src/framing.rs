//! Length-prefixed `postcard` binary framing helpers (`4-byte BE length + postcard payload`).

use bytes::{Buf, BufMut, BytesMut};
use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;

/// Number of bytes in the big-endian frame length prefix.
pub const FRAME_HEADER_BYTES: usize = 4;

/// Default maximum permitted frame payload length (`64 MiB`).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Errors produced when encoding or decoding length-prefixed `postcard` frames.
#[derive(Debug, Error)]
pub enum ProtoError {
    /// Serialized or declared frame payload exceeds the configured maximum size.
    #[error("frame payload length {len} exceeds maximum allowed {max} bytes")]
    FrameTooLarge {
        /// Actual or declared payload length in bytes.
        len: usize,
        /// Configured upper bound in bytes.
        max: usize,
    },
    /// Frame payload length cannot be represented as a 32-bit unsigned prefix.
    #[error("frame payload length {len} exceeds 32-bit length prefix")]
    LengthOverflow {
        /// Payload length in bytes.
        len: usize,
    },
    /// Input buffer does not contain a complete frame.
    #[error("incomplete frame: needed {needed} bytes, only {available} available")]
    IncompleteFrame {
        /// Total bytes required for the header or complete frame.
        needed: usize,
        /// Total bytes available in the input slice.
        available: usize,
    },
    /// Input slice contains unexpected trailing bytes after a complete frame.
    #[error("unexpected {remaining} trailing bytes after decoded frame")]
    TrailingBytes {
        /// Number of trailing unconsumed bytes.
        remaining: usize,
    },
    /// `postcard` serialization failure.
    #[error("failed to serialize postcard frame payload: {0}")]
    Encode(#[source] postcard::Error),
    /// `postcard` deserialization failure.
    #[error("failed to deserialize postcard frame payload: {0}")]
    Decode(#[source] postcard::Error),
}

/// Encodes `value` into a newly allocated buffer (`4-byte BE length + postcard payload`)
/// using [`DEFAULT_MAX_FRAME_BYTES`].
///
/// # Errors
///
/// Returns [`ProtoError::Encode`] if serialization fails or [`ProtoError::FrameTooLarge`] if the
/// encoded payload exceeds [`DEFAULT_MAX_FRAME_BYTES`].
pub fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtoError> {
    encode_frame_with_limit(value, DEFAULT_MAX_FRAME_BYTES)
}

/// Encodes `value` into a newly allocated buffer (`4-byte BE length + postcard payload`),
/// enforcing `max_frame_bytes`.
///
/// # Errors
///
/// Returns [`ProtoError::Encode`] if serialization fails or [`ProtoError::FrameTooLarge`] /
/// [`ProtoError::LengthOverflow`] if the payload exceeds `max_frame_bytes` or `u32::MAX`.
pub fn encode_frame_with_limit<T: Serialize>(
    value: &T,
    max_frame_bytes: usize,
) -> Result<Vec<u8>, ProtoError> {
    let payload = postcard::to_stdvec(value).map_err(ProtoError::Encode)?;
    let len = payload.len();
    if len > max_frame_bytes {
        return Err(ProtoError::FrameTooLarge {
            len,
            max: max_frame_bytes,
        });
    }
    let len_u32 = u32::try_from(len).map_err(|_| ProtoError::LengthOverflow { len })?;

    let mut out = Vec::with_capacity(FRAME_HEADER_BYTES + len);
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Encodes `value` into `buf` (`4-byte BE length + postcard payload`), enforcing `max_frame_bytes`.
///
/// # Errors
///
/// Returns [`ProtoError::Encode`] if serialization fails or [`ProtoError::FrameTooLarge`] /
/// [`ProtoError::LengthOverflow`] if the payload exceeds `max_frame_bytes` or `u32::MAX`.
pub fn encode_frame_into<T: Serialize>(
    value: &T,
    buf: &mut BytesMut,
    max_frame_bytes: usize,
) -> Result<(), ProtoError> {
    let payload = postcard::to_stdvec(value).map_err(ProtoError::Encode)?;
    let len = payload.len();
    if len > max_frame_bytes {
        return Err(ProtoError::FrameTooLarge {
            len,
            max: max_frame_bytes,
        });
    }
    let len_u32 = u32::try_from(len).map_err(|_| ProtoError::LengthOverflow { len })?;

    buf.reserve(FRAME_HEADER_BYTES + len);
    buf.put_u32(len_u32);
    buf.put_slice(&payload);
    Ok(())
}

/// Decodes a single exact length-prefixed frame from `bytes` using [`DEFAULT_MAX_FRAME_BYTES`].
///
/// # Errors
///
/// Returns an error if `bytes` is truncated, exceeds [`DEFAULT_MAX_FRAME_BYTES`], contains trailing
/// bytes after the frame, or fails `postcard` deserialization.
pub fn decode_frame<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ProtoError> {
    decode_frame_with_limit(bytes, DEFAULT_MAX_FRAME_BYTES)
}

/// Decodes a single exact length-prefixed frame from `bytes`, enforcing `max_frame_bytes`.
///
/// # Errors
///
/// Returns an error if `bytes` is truncated, exceeds `max_frame_bytes`, contains trailing bytes
/// after the frame, or fails `postcard` deserialization.
pub fn decode_frame_with_limit<T: DeserializeOwned>(
    bytes: &[u8],
    max_frame_bytes: usize,
) -> Result<T, ProtoError> {
    if bytes.len() < FRAME_HEADER_BYTES {
        return Err(ProtoError::IncompleteFrame {
            needed: FRAME_HEADER_BYTES,
            available: bytes.len(),
        });
    }
    let header: [u8; FRAME_HEADER_BYTES] = [bytes[0], bytes[1], bytes[2], bytes[3]];
    let len = u32::from_be_bytes(header) as usize;
    if len > max_frame_bytes {
        return Err(ProtoError::FrameTooLarge {
            len,
            max: max_frame_bytes,
        });
    }

    let total_needed = FRAME_HEADER_BYTES.saturating_add(len);
    if bytes.len() < total_needed {
        return Err(ProtoError::IncompleteFrame {
            needed: total_needed,
            available: bytes.len(),
        });
    }
    if bytes.len() > total_needed {
        return Err(ProtoError::TrailingBytes {
            remaining: bytes.len() - total_needed,
        });
    }

    postcard::from_bytes(&bytes[FRAME_HEADER_BYTES..total_needed]).map_err(ProtoError::Decode)
}

/// Attempts to decode the next length-prefixed frame from a streaming [`BytesMut`] buffer.
///
/// Checks the 4-byte big-endian length header immediately so oversized frames are rejected before
/// buffering the entire payload. Returns `Ok(None)` when more bytes are needed.
///
/// # Errors
///
/// Returns [`ProtoError::FrameTooLarge`] if the declared frame length exceeds `max_frame_bytes`, or
/// [`ProtoError::Decode`] if the complete payload fails `postcard` deserialization.
pub fn try_decode_frame<T: DeserializeOwned>(
    buf: &mut BytesMut,
    max_frame_bytes: usize,
) -> Result<Option<T>, ProtoError> {
    if buf.len() < FRAME_HEADER_BYTES {
        return Ok(None);
    }
    let header: [u8; FRAME_HEADER_BYTES] = [buf[0], buf[1], buf[2], buf[3]];
    let len = u32::from_be_bytes(header) as usize;
    if len > max_frame_bytes {
        return Err(ProtoError::FrameTooLarge {
            len,
            max: max_frame_bytes,
        });
    }

    let total_needed = FRAME_HEADER_BYTES.saturating_add(len);
    if buf.len() < total_needed {
        return Ok(None);
    }

    buf.advance(FRAME_HEADER_BYTES);
    let payload = buf.split_to(len);
    let decoded = postcard::from_bytes(&payload).map_err(ProtoError::Decode)?;
    Ok(Some(decoded))
}
