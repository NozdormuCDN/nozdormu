#![forbid(unsafe_code)]
//! Multi-tier chunked HTTP cache engine for `nozdormu-edge`.
//!
//! Implements:
//! - Two-phase `Vary` key (`PrimaryKey` + `VarianceKey`) and `1 MiB` immutable [`Bytes`](bytes::Bytes)
//!   chunk storage (`ObjectMeta` + `ChunkKey`).
//! - Sharded [`UncacheablePredictor`] bypassing dynamic endpoints cleanly.
//! - Per-`ChunkKey` [`ChunkLockTable`] with `Drop` `Dangling` self-healing and `watch`-based
//!   header-ready cursor-isolated streaming.
//! - L1 sharded [`ShardedS3Fifo`] compact-array arena with lazy saturating `AtomicU8` (`0..=3`)
//!   access bits, dual byte/entry watermarks, P2C shard eviction, and L2 admission filtering.
//! - L2 [`NvmeRegionStore`] sequential region volume (`FileExt::write_at` / lock-free
//!   `FileExt::read_at` + `CRC32` headers) and atomic per-shard checkpoints.
//! - $O(1)$ [`InvalidationWatermarks`] (`Delete` / `Expire`) and deduplicated async
//!   [`PrefetchQueue`].

pub mod engine;
pub mod error;
pub mod key;
pub mod l1_s3fifo;
pub mod l2_nvme;
pub mod lock;
pub mod meta;
pub mod predictor;
pub mod purge;
pub mod subsystem;

pub use engine::{CacheConfig, CacheEngine};
pub use error::CacheError;
pub use key::{CacheKey, ChunkKey, PrimaryKey, VarianceKey, VaryIndex, VarySpec};
pub use l1_s3fifo::{CompactIndex, L1Stats, L2AdmissionPolicy, ShardedS3Fifo};
pub use l2_nvme::{
    DEFAULT_REGION_SIZE_BYTES, DiskLocation, MAX_REGION_SIZE_BYTES, NvmeConfig, NvmeRecoveryReport,
    NvmeRegionStore,
};
pub use lock::{
    ChunkLockTable, FlightState, FrameBatch, HeaderWaitOutcome, LockOutcome, ReadWatcher,
    WritePermit,
};
pub use meta::{
    ByteRange, CACHE_TAG_HEADER, CacheControl, CacheStatus, Cacheability, ChunkData,
    DEFAULT_CHUNK_SIZE, ObjectMeta, RangeParseResult, TtlState, X_CACHE_HEADER, build_object_meta,
    classify_response_cacheability, compute_ttl_ms, extract_vary_headers, is_cacheable_status,
    parse_byte_range, parse_cache_control, parse_cache_tags, parse_content_range,
    parse_open_byte_range, request_matches_bypass_cookie, unix_now_ms,
};
pub use predictor::UncacheablePredictor;
pub use purge::{
    InvalidationState, InvalidationWatermarks, PrefetchFetcher, PrefetchFuture, PrefetchQueue,
    PrefetchTask, normalize_purge_path,
};
pub use subsystem::CacheSubsystem;
