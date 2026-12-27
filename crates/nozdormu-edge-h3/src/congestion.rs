//! Pure-Rust HTTP/3 QUIC congestion control configuration and `SSCP-PROB` controller
//! re-exported from the standalone `windlord-quinn` infrastructure crate.

pub use windlord::quinn::{
    DEFAULT_H3_MAX_WINDOW_BYTES, H3CongestionAlgo, H3TransportOptions, MAX_H3_MAX_WINDOW_BYTES,
    ProbConfig, ProbController, build_controller_factory,
};
