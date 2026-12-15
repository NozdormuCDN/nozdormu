#![forbid(unsafe_code)]
//! Pure-Rust zero-unsafe DNS wire codec (`RFC 1035`, `EDNS0`, `ECS`, `SVCB`/`HTTPS`, and `DNSSEC`).
//!
//! Provides:
//! - [`DnsName`] with `RFC 4034` §6.1 canonical ordering, arbitrary binary label support (`\x00`),
//!   and `RFC 1035` compression/decompression bounded by [`MAX_COMPRESSION_JUMPS`].
//! - Complete wire encoding/decoding for `A`, `NS`, `CNAME`, `SOA`, `PTR`, `MX`, `TXT`, `AAAA`,
//!   `SRV`, `CAA`, `SVCB`/`HTTPS` (`RFC 9460`), `DNSKEY`, `RRSIG`, `NSEC`, `DS`, and `EDNS0`/`ECS`.
//! - [`encode_message`], [`decode_message`], [`encode_tcp_frame`], [`try_decode_tcp_frame`],
//!   [`encode_canonical_rdata`], and [`NsecTypeBitmap`].

pub mod dnssec;
pub mod edns;
pub mod error;
pub mod header;
pub mod message;
pub mod name;
pub mod question;
pub mod rdata;
pub mod record;
pub mod svcb;
pub mod types;

pub use dnssec::{DnsKeyData, DsData, NsecData, NsecTypeBitmap, RrsigData};
pub use edns::{ClientSubnet, EDNS_OPT_ECS, EDNS_OPT_PADDING, Edns0Opt, EdnsOption};
pub use error::WireError;
pub use header::{DNS_HEADER_LEN, DnsHeader};
pub use message::{
    DnsMessage, MAX_TCP_FRAME_LEN, decode_message, encode_message, encode_tcp_frame,
    try_decode_tcp_frame,
};
pub use name::{DnsName, LabelIter, MAX_COMPRESSION_JUMPS, MAX_LABEL_LEN, MAX_NAME_WIRE_LEN};
pub use question::DnsQuestion;
pub use rdata::{RData, encode_canonical_rdata, try_encode_canonical_rdata};
pub use record::DnsRecord;
pub use svcb::{SvcbData, SvcbParam};
pub use types::{Opcode, RCode, RecordClass, RecordType};
