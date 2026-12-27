#![forbid(unsafe_code)]
//! Pure-Rust zero-unsafe DNS wire codec (`RFC 1035`, `EDNS0`, `ECS`, `DNS` Cookies, `SVCB`/`HTTPS`,
//! and `DNSSEC`).
//!
//! Provides:
//! - [`DnsName`] with `SmallVec<[u8; 64]>` inline storage, `RFC 4034` §6.1 canonical ordering,
//!   arbitrary binary label support (`\x00`), and stack-resident `RFC 1035` compression/decompression
//!   bounded by [`MAX_COMPRESSION_JUMPS`].
//! - Complete wire encoding/decoding for `A`, `NS`, `CNAME`, `SOA`, `PTR`, `MX`, `TXT`, `AAAA`,
//!   `SRV`, `CAA`, `SVCB`/`HTTPS` (`RFC 9460`), `DNSKEY`, `RRSIG`, `NSEC`, `DS`, `EDNS0`/`ECS`, and
//!   `RFC 7873` / `RFC 9018` `DNS` Cookies.
//! - Zero-allocation authoritative fast-path parser ([`inspect_fast_query`], [`FastQuery`]) and
//!   precompiled `0xC00C` slice-direct encoders.

pub mod dnssec;
pub mod edns;
pub mod error;
pub mod fast;
pub mod header;
pub mod message;
pub mod name;
pub mod question;
pub mod rdata;
pub mod record;
pub mod svcb;
pub mod types;

pub use dnssec::{DnsKeyData, DsData, NsecData, NsecTypeBitmap, RrsigData};
pub use edns::{
    ClientSubnet, DNS_CLIENT_COOKIE_LEN, DNS_MAX_SERVER_COOKIE_LEN, DNS_MIN_SERVER_COOKIE_LEN,
    DNS_RFC9018_SERVER_COOKIE_LEN, DnsCookie, EDNS_OPT_COOKIE, EDNS_OPT_ECS, EDNS_OPT_PADDING,
    Edns0Opt, EdnsOption,
};
pub use error::WireError;
pub use fast::{
    FastEdns, FastPacketDisposition, FastQuery, encode_formerr_into_slice,
    encode_precompiled_fast_response, encode_simple_fast_response, encode_slip_fast_response,
    inspect_fast_query, precompile_static_rrset_wire,
};
pub use header::{DNS_HEADER_LEN, DnsHeader};
pub use message::{
    DnsMessage, MAX_TCP_FRAME_LEN, decode_message, encode_message, encode_message_into,
    encode_tcp_frame, try_decode_tcp_frame,
};
pub use name::{
    DnsName, LabelIter, MAX_COMPRESSION_JUMPS, MAX_LABEL_LEN, MAX_NAME_WIRE_LEN,
    next_parent_wire_offset,
};
pub use question::DnsQuestion;
pub use rdata::{RData, encode_canonical_rdata, try_encode_canonical_rdata};
pub use record::DnsRecord;
pub use svcb::{SvcbData, SvcbParam};
pub use types::{Opcode, RCode, RecordClass, RecordType};
