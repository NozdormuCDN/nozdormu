//! Error types for DNS wire encoding and decoding.

use thiserror::Error;

use crate::types::RecordType;

/// Errors produced when parsing, validating, encoding, or decoding DNS wire data.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum WireError {
    /// Input buffer ended unexpectedly while reading a DNS structure.
    #[error("unexpected end of DNS wire input")]
    UnexpectedEof,

    /// Input buffer contained unconsumed bytes after decoding a complete DNS message.
    #[error("trailing {remaining} byte(s) after DNS message")]
    TrailingBytes {
        /// Number of unconsumed trailing bytes.
        remaining: usize,
    },

    /// A DNS domain label exceeded the 63-octet limit.
    #[error("DNS label length {len} exceeds 63 octets")]
    LabelTooLong {
        /// Length of the offending label in octets.
        len: usize,
    },

    /// A zero-length DNS label appeared before the terminating root label.
    #[error("empty DNS label encountered")]
    EmptyLabel,

    /// Total uncompressed wire length of a domain name exceeded 255 octets.
    #[error("DNS domain name wire length {len} exceeds 255 octets")]
    NameTooLong {
        /// Total wire length in octets.
        len: usize,
    },

    /// Name compression pointers exceeded `MAX_COMPRESSION_JUMPS` or formed a self-loop.
    #[error("DNS name compression loop or jump limit exceeded")]
    CompressionLoop,

    /// A compression pointer pointed forward, into the DNS header, or out of bounds.
    #[error("invalid DNS compression pointer at offset {offset} targeting {target}")]
    InvalidCompressionPointer {
        /// Byte offset of the pointer in the DNS message.
        offset: usize,
        /// Decoded target offset.
        target: usize,
    },

    /// An unknown or reserved DNS label type prefix (`0x40` or `0x80`) was encountered.
    #[error("invalid DNS label type byte 0x{0:02x}")]
    InvalidLabelType(u8),

    /// A text-format DNS name contained an invalid escape sequence.
    #[error("invalid escape sequence in DNS name")]
    InvalidEscape,

    /// An `EDNS0` Client Subnet (`ECS`) option specified an invalid address family.
    #[error("invalid ECS address family {0}")]
    InvalidAddressFamily(u16),

    /// An `EDNS0` Client Subnet (`ECS`) prefix length exceeded the address family maximum.
    #[error("invalid {family} prefix length {prefix_len}")]
    InvalidPrefixLen {
        /// Address family name (`"IPv4"` or `"IPv6"`).
        family: &'static str,
        /// Invalid prefix length.
        prefix_len: u8,
    },

    /// Record `RDATA` failed structural or length validation.
    #[error("invalid {rtype} RDATA: {reason}")]
    InvalidRData {
        /// Record type being encoded or decoded.
        rtype: RecordType,
        /// Human-readable validation failure reason.
        reason: String,
    },

    /// An `SVCB`/`HTTPS` service parameter failed validation.
    #[error("invalid SVCB parameter key {key}: {reason}")]
    InvalidSvcbParam {
        /// Parameter key code.
        key: u16,
        /// Validation failure reason.
        reason: String,
    },

    /// An `EDNS0` `OPT` record violated `RFC 6891` placement or owner rules.
    #[error("invalid OPT record: {0}")]
    InvalidOptRecord(&'static str),

    /// The encoded DNS message could not fit within `max_bytes` even after truncation.
    #[error("DNS message size {size} exceeds max_bytes {max_bytes}")]
    MessageTooLarge {
        /// Minimum required size in bytes.
        size: usize,
        /// Caller-specified size limit.
        max_bytes: usize,
    },

    /// A `TCP` DNS frame exceeded the 16-bit (`65535` byte) length prefix limit.
    #[error("DNS TCP frame length {len} exceeds maximum {max_len}")]
    TcpFrameTooLarge {
        /// Actual frame payload length.
        len: usize,
        /// Maximum permitted length (`65535`).
        max_len: usize,
    },
}
