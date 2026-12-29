//! Length-prefixed `postcard` binary framing helpers (`4-byte BE length + postcard payload`).

use bytes::{Buf, BufMut, BytesMut};
use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;

#[doc = "Negotiated media type for Edge and DNS streams with certificate receipts."]
pub const WATCH_CONTENT_TYPE: &str = "application/vnd.nozdormu.watch.v3+postcard";

/// Number of bytes in the big-endian frame length prefix.
pub const FRAME_HEADER_BYTES: usize = 4;

/// Default maximum permitted frame payload length (`64 MiB`).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Maximum total `WatchHub` wire frame byte length (`4B` length prefix + `postcard` payload `< 64 MiB`).
pub const MAX_HUB_WIRE_FRAME_BYTES: usize = DEFAULT_MAX_FRAME_BYTES;

/// Maximum total `WatchHub` `DeltaBatch` wire frame byte length (`<= 60 MiB < MAX_HUB_WIRE_FRAME_BYTES`).
pub const MAX_DELTA_BATCH_WIRE_BYTES: usize = 60 * 1024 * 1024;

/// Maximum on-disk Agent `snapshot.enc` / `dns_snapshot.enc` ciphertext length (`<= 64 MiB`).
pub const MAX_AGENT_ENC_FILE_BYTES: usize = 64 * 1024 * 1024;

/// Exact worst-case cryptographic envelope overhead (`NOZSNAP3` / `NOZDNSS2`:
/// `8B magic + 24B (rev, cache_epoch, key_id) + 1568B ML-KEM-1024 CT + 16B salt + 12B nonce + 16B AES-GCM tag`).
pub const MAX_SNAPSHOT_ENC_OVERHEAD_BYTES: usize = 8 + 24 + 1568 + 16 + 12 + 16;

/// Soft capacity warning threshold percentage (`80%`) used to trigger epoch compaction.
pub const CAPACITY_WARN_PERCENT: usize = 80;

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

/// Computes the exact total wire frame length (`4B` length prefix + `postcard` payload) for `value`.
///
/// # Errors
///
/// Returns [`ProtoError::Encode`] if serialization fails or [`ProtoError::LengthOverflow`] if the
/// payload exceeds `u32::MAX`.
pub fn wire_frame_total_len<T: Serialize>(value: &T) -> Result<usize, ProtoError> {
    let payload = postcard::to_stdvec(value).map_err(ProtoError::Encode)?;
    let len = payload.len();
    if u32::try_from(len).is_err() {
        return Err(ProtoError::LengthOverflow { len });
    }
    Ok(FRAME_HEADER_BYTES.saturating_add(len))
}

/// Computes the exact encrypted `snapshot.enc` ciphertext length upper bound for `snapshot`.
///
/// # Errors
///
/// Returns [`ProtoError::Encode`] if `postcard` serialization fails.
pub fn snapshot_enc_len_upper_bound<T: Serialize>(snapshot: &T) -> Result<usize, ProtoError> {
    let payload = postcard::to_stdvec(snapshot).map_err(ProtoError::Encode)?;
    Ok(payload
        .len()
        .saturating_add(MAX_SNAPSHOT_ENC_OVERHEAD_BYTES))
}

/// Enforces the `FullSnapshot` wire frame limit (`total_wire_bytes < MAX_HUB_WIRE_FRAME_BYTES`).
///
/// # Errors
///
/// Returns [`ProtoError::FrameTooLarge`] if `total_wire_bytes >= MAX_HUB_WIRE_FRAME_BYTES`.
pub fn check_full_snapshot_wire_limit<T: Serialize>(frame: &T) -> Result<usize, ProtoError> {
    let total = wire_frame_total_len(frame)?;
    if total >= MAX_HUB_WIRE_FRAME_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len: total,
            max: MAX_HUB_WIRE_FRAME_BYTES - 1,
        });
    }
    Ok(total)
}

/// Enforces the `DeltaBatch` wire frame limit (`total_wire_bytes <= MAX_DELTA_BATCH_WIRE_BYTES`).
///
/// # Errors
///
/// Returns [`ProtoError::FrameTooLarge`] if `total_wire_bytes > MAX_DELTA_BATCH_WIRE_BYTES`.
pub fn check_delta_batch_wire_limit<T: Serialize>(frame: &T) -> Result<usize, ProtoError> {
    let total = wire_frame_total_len(frame)?;
    if total > MAX_DELTA_BATCH_WIRE_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len: total,
            max: MAX_DELTA_BATCH_WIRE_BYTES,
        });
    }
    Ok(total)
}

/// Enforces the Agent on-disk `snapshot.enc` ciphertext limit (`<= MAX_AGENT_ENC_FILE_BYTES`).
///
/// # Errors
///
/// Returns [`ProtoError::FrameTooLarge`] if the ciphertext length exceeds [`MAX_AGENT_ENC_FILE_BYTES`].
pub fn check_agent_enc_file_limit<T: Serialize>(snapshot: &T) -> Result<usize, ProtoError> {
    let total = snapshot_enc_len_upper_bound(snapshot)?;
    if total > MAX_AGENT_ENC_FILE_BYTES {
        return Err(ProtoError::FrameTooLarge {
            len: total,
            max: MAX_AGENT_ENC_FILE_BYTES,
        });
    }
    Ok(total)
}
