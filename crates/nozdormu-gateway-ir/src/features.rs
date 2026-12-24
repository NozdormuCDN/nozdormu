//! Three-tier runtime feature toggles (`Global -> Gateway -> Route`) and compiled route bitmasks.

use serde::{Deserialize, Serialize};

/// Global master mode for an optional gateway subsystem (`Global` tier).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GlobalFeatureMode {
    /// Hard kill-switch: disables the subsystem globally regardless of Gateway/Route overrides.
    Off,
    /// Lazy on-demand mode: subsystem remains dormant unless a Gateway or Route enables it.
    #[default]
    OnDemand,
    /// Default-on mode: subsystem is active unless a Gateway or Route explicitly disables it.
    On,
}

impl GlobalFeatureMode {
    /// Returns `true` when lower tiers are allowed to activate this feature.
    #[must_use]
    pub const fn allows_activation(self) -> bool {
        !matches!(self, Self::Off)
    }
}

/// Per-Gateway or per-Route feature override (`Gateway` and `Route` tiers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FeatureOverride {
    /// Inherit the effective state from the parent tier.
    #[default]
    Inherit,
    /// Explicitly enable the feature (subject to `GlobalFeatureMode != Off`).
    Enabled,
    /// Explicitly disable the feature for this Gateway or Route.
    Disabled,
}

/// Global master switches for all optional zero-overhead gateway subsystems.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalFeatureGates {
    /// Master toggle for the `zephrys` WAF subsystem.
    #[serde(default)]
    pub waf: GlobalFeatureMode,
    /// Master toggle for L1 in-memory `S3-FIFO` caching.
    #[serde(default)]
    pub cache_l1: GlobalFeatureMode,
    /// Master toggle for L2 sequential `NVMe` region caching.
    #[serde(default)]
    pub cache_l2_nvme: GlobalFeatureMode,
    /// Master toggle for Origin Shield routing (`Dedicated` or `PeerRing`).
    #[serde(default)]
    pub origin_shield: GlobalFeatureMode,
    /// Master toggle for embedded `lers-core` automatic HTTPS (`Auto-TLS`).
    #[serde(default)]
    pub auto_tls: GlobalFeatureMode,
}

impl Default for GlobalFeatureGates {
    fn default() -> Self {
        Self::on_demand()
    }
}

impl GlobalFeatureGates {
    /// All optional subsystems start dormant and activate lazily when configured.
    #[must_use]
    pub const fn on_demand() -> Self {
        Self {
            waf: GlobalFeatureMode::OnDemand,
            cache_l1: GlobalFeatureMode::OnDemand,
            cache_l2_nvme: GlobalFeatureMode::OnDemand,
            origin_shield: GlobalFeatureMode::OnDemand,
            auto_tls: GlobalFeatureMode::OnDemand,
        }
    }

    /// Hard-disables every optional subsystem (minimum RSS pure-proxy baseline).
    #[must_use]
    pub const fn all_off() -> Self {
        Self {
            waf: GlobalFeatureMode::Off,
            cache_l1: GlobalFeatureMode::Off,
            cache_l2_nvme: GlobalFeatureMode::Off,
            origin_shield: GlobalFeatureMode::Off,
            auto_tls: GlobalFeatureMode::Off,
        }
    }

    /// Legacy CDN cluster defaults: local `auto_tls` stays off (`nozdormu-ctrl-acme` owns issuance),
    /// while WAF, cache tiers, and Origin Shield remain on-demand per site policy.
    #[must_use]
    pub const fn cdn_defaults() -> Self {
        Self {
            waf: GlobalFeatureMode::OnDemand,
            cache_l1: GlobalFeatureMode::OnDemand,
            cache_l2_nvme: GlobalFeatureMode::OnDemand,
            origin_shield: GlobalFeatureMode::OnDemand,
            auto_tls: GlobalFeatureMode::Off,
        }
    }
}

/// Default feature overrides attached to a Gateway or Listener (`Gateway` tier).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GatewayFeatureDefaults {
    /// Default WAF override for routes attached to this Gateway.
    #[serde(default)]
    pub waf: FeatureOverride,
    /// Default L1 cache override for routes attached to this Gateway.
    #[serde(default)]
    pub cache_l1: FeatureOverride,
    /// Default L2 `NVMe` cache override for routes attached to this Gateway.
    #[serde(default)]
    pub cache_l2_nvme: FeatureOverride,
    /// Default Origin Shield override for routes attached to this Gateway.
    #[serde(default)]
    pub origin_shield: FeatureOverride,
}

/// Resolves the effective runtime enablement across `Global -> Gateway -> Route`.
///
/// `GlobalFeatureMode::Off` always acts as a hard kill-switch.
#[must_use]
pub const fn resolve_three_tier(
    global: GlobalFeatureMode,
    gateway: FeatureOverride,
    route: FeatureOverride,
) -> bool {
    let default_on = match global {
        GlobalFeatureMode::Off => return false,
        GlobalFeatureMode::OnDemand => false,
        GlobalFeatureMode::On => true,
    };
    match route {
        FeatureOverride::Enabled => true,
        FeatureOverride::Disabled => false,
        FeatureOverride::Inherit => match gateway {
            FeatureOverride::Enabled => true,
            FeatureOverride::Disabled => false,
            FeatureOverride::Inherit => default_on,
        },
    }
}

/// Pre-computed per-route feature bitmask evaluated at IR compile time.
///
/// Allows the request hot path to test feature enablement with a single bitwise AND
/// instead of walking `Global -> Gateway -> Route` policy objects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct RouteFeatureFlags(pub u32);

impl RouteFeatureFlags {
    /// WAF inspection is active for this route.
    pub const WAF_ACTIVE: u32 = 1 << 0;
    /// WAF profile is strictly inbound-only (no response body inspection).
    pub const WAF_INBOUND_ONLY: u32 = 1 << 1;
    /// L1 in-memory `S3-FIFO` caching is active for this route.
    pub const CACHE_L1: u32 = 1 << 2;
    /// L2 sequential `NVMe` region caching is active for this route.
    pub const CACHE_L2_NVME: u32 = 1 << 3;
    /// Origin Shield routing is active for this route.
    pub const ORIGIN_SHIELD: u32 = 1 << 4;
    /// Dynamic Gzip/Brotli response compression is enabled for this route.
    pub const COMPRESSION: u32 = 1 << 5;
    /// Governance rules (ACL, GCRA rate limit, URL auth, or `dredge` edge rules) are active.
    pub const GOVERNANCE_ACTIVE: u32 = 1 << 6;
    /// One or more Gateway API filters are attached to this route.
    pub const HAS_FILTERS: u32 = 1 << 7;
    /// Multiple weighted backend references require traffic splitting.
    pub const HAS_WEIGHTED_SPLIT: u32 = 1 << 8;
    /// Explicit timeout or retry policies are attached to this route.
    pub const HAS_RETRY_TIMEOUT: u32 = 1 << 9;
    /// Route carries gRPC traffic (`GRPCRoute` or gRPC backend protocol).
    pub const IS_GRPC: u32 = 1 << 10;
    /// Route is eligible for the zero-`HeaderMap` `direct_ingress_h1` fast path.
    pub const DIRECT_H1_ELIGIBLE: u32 = 1 << 11;

    /// Returns an empty flag set (`0`).
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Constructs flags from raw bit representation.
    #[must_use]
    pub const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Returns the raw bit representation.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Returns `true` when all bits in `mask` are set.
    #[must_use]
    pub const fn contains(self, mask: u32) -> bool {
        (self.0 & mask) == mask
    }

    /// Returns a copy with all bits in `mask` set.
    #[must_use]
    pub const fn with(self, mask: u32) -> Self {
        Self(self.0 | mask)
    }

    /// Returns a copy with all bits in `mask` cleared.
    #[must_use]
    pub const fn without(self, mask: u32) -> Self {
        Self(self.0 & !mask)
    }
}
