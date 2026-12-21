//! IPv4/IPv6 CIDR radix trie access control with longest-prefix precedence.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use nozdormu_proto::IpAclConfig;

use crate::error::RulesError;

/// Access control decision for a client IP address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclAction {
    /// Request is allowed to proceed.
    Allow,
    /// Request is denied (`403 Forbidden`).
    Deny,
}

#[derive(Debug, Clone, Copy, Default)]
struct TrieNode {
    children: [Option<u32>; 2],
    decision: Option<AclAction>,
}

#[derive(Debug, Clone)]
struct BinaryRadixTrie {
    nodes: Vec<TrieNode>,
    max_bits: u8,
}

impl BinaryRadixTrie {
    fn new(max_bits: u8) -> Self {
        Self {
            nodes: vec![TrieNode::default()],
            max_bits,
        }
    }

    fn insert(&mut self, addr_bits: u128, prefix_len: u8, action: AclAction) {
        let mut node_idx = 0usize;
        let len = prefix_len.min(self.max_bits);
        for bit_pos in 0..len {
            let shift = u32::from(self.max_bits - 1 - bit_pos);
            let bit = ((addr_bits >> shift) & 1) as usize;
            let next_idx = if let Some(existing) = self.nodes[node_idx].children[bit] {
                existing as usize
            } else {
                let new_idx = self.nodes.len();
                self.nodes.push(TrieNode::default());
                if let Ok(idx_u32) = u32::try_from(new_idx) {
                    self.nodes[node_idx].children[bit] = Some(idx_u32);
                }
                new_idx
            };
            node_idx = next_idx;
        }
        // Deterministic tie-break when the exact same CIDR appears in both allow and deny:
        // Deny takes precedence over Allow (fail-closed).
        match self.nodes[node_idx].decision {
            Some(AclAction::Deny) => {}
            _ => self.nodes[node_idx].decision = Some(action),
        }
    }

    fn longest_match(&self, addr_bits: u128) -> Option<AclAction> {
        let mut node_idx = 0usize;
        let mut best = self.nodes[0].decision;
        for bit_pos in 0..self.max_bits {
            let shift = u32::from(self.max_bits - 1 - bit_pos);
            let bit = ((addr_bits >> shift) & 1) as usize;
            let Some(next) = self.nodes[node_idx].children[bit] else {
                break;
            };
            node_idx = next as usize;
            if let Some(dec) = self.nodes[node_idx].decision {
                best = Some(dec);
            }
        }
        best
    }
}

/// Compiled IPv4 (32-bit) and IPv6 (128-bit) CIDR radix trie ACL.
#[derive(Debug, Clone)]
pub struct IpCidrAcl {
    v4: BinaryRadixTrie,
    v6: BinaryRadixTrie,
    default_allow: bool,
}

impl Default for IpCidrAcl {
    fn default() -> Self {
        Self {
            v4: BinaryRadixTrie::new(32),
            v6: BinaryRadixTrie::new(128),
            default_allow: true,
        }
    }
}

impl IpCidrAcl {
    /// Compiles an [`IpAclConfig`] into dual IPv4/IPv6 binary radix tries.
    ///
    /// # Errors
    ///
    /// Returns [`RulesError::InvalidCidr`] if any entry cannot be parsed as an IPv4/IPv6 CIDR
    /// or bare IP address.
    pub fn compile(config: &IpAclConfig) -> Result<Self, RulesError> {
        let mut acl = Self {
            v4: BinaryRadixTrie::new(32),
            v6: BinaryRadixTrie::new(128),
            default_allow: config.default_allow,
        };

        for raw in &config.allow_cidrs {
            acl.insert_cidr(raw, AclAction::Allow)?;
        }
        for raw in &config.deny_cidrs {
            acl.insert_cidr(raw, AclAction::Deny)?;
        }

        Ok(acl)
    }

    fn insert_cidr(&mut self, raw: &str, action: AclAction) -> Result<(), RulesError> {
        match parse_cidr(raw)? {
            ParsedCidr::V4 { net, prefix } => {
                self.v4.insert(u128::from(u32::from(net)), prefix, action);
            }
            ParsedCidr::V6 { net, prefix } => {
                self.v6.insert(u128::from(net), prefix, action);
            }
        }
        Ok(())
    }

    /// Returns `true` when this ACL unconditionally allows every IP address.
    #[must_use]
    pub fn is_allow_all(&self) -> bool {
        self.default_allow
            && self.v4.nodes.len() == 1
            && self.v6.nodes.len() == 1
            && self.v4.nodes[0].decision != Some(AclAction::Deny)
            && self.v6.nodes[0].decision != Some(AclAction::Deny)
    }

    /// Evaluates the client `ip` using longest-prefix match, falling back to `default_allow`.
    ///
    /// Returns `true` when the request is permitted, or `false` when denied.
    #[must_use]
    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        self.evaluate(ip) == AclAction::Allow
    }

    /// Evaluates the client `ip` and returns the matching [`AclAction`].
    #[must_use]
    pub fn evaluate(&self, ip: IpAddr) -> AclAction {
        let matched = match (ip, ip.to_canonical()) {
            (IpAddr::V6(orig_v6), IpAddr::V4(v4)) => self
                .v4
                .longest_match(u128::from(u32::from(v4)))
                .or_else(|| self.v6.longest_match(u128::from(orig_v6))),
            (_, IpAddr::V4(v4)) => self.v4.longest_match(u128::from(u32::from(v4))),
            (_, IpAddr::V6(v6)) => self.v6.longest_match(u128::from(v6)),
        };
        matched.unwrap_or(if self.default_allow {
            AclAction::Allow
        } else {
            AclAction::Deny
        })
    }
}

enum ParsedCidr {
    V4 { net: Ipv4Addr, prefix: u8 },
    V6 { net: Ipv6Addr, prefix: u8 },
}

fn parse_cidr(raw: &str) -> Result<ParsedCidr, RulesError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RulesError::InvalidCidr {
            cidr: raw.to_owned(),
            reason: "empty CIDR string".to_owned(),
        });
    }

    let (ip_str, prefix_opt) = match trimmed.split_once('/') {
        Some((ip, p)) => (ip.trim(), Some(p.trim())),
        None => (trimmed, None),
    };

    let addr: IpAddr = ip_str.parse().map_err(|_| RulesError::InvalidCidr {
        cidr: raw.to_owned(),
        reason: format!("invalid IP address `{ip_str}`"),
    })?;

    match addr {
        IpAddr::V4(v4) => {
            let prefix = match prefix_opt {
                Some(p) => p.parse::<u8>().map_err(|_| RulesError::InvalidCidr {
                    cidr: raw.to_owned(),
                    reason: format!("invalid IPv4 prefix length `{p}`"),
                })?,
                None => 32,
            };
            if prefix > 32 {
                return Err(RulesError::InvalidCidr {
                    cidr: raw.to_owned(),
                    reason: format!("IPv4 prefix length {prefix} exceeds 32"),
                });
            }
            let raw_bits = u32::from(v4);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            Ok(ParsedCidr::V4 {
                net: Ipv4Addr::from(raw_bits & mask),
                prefix,
            })
        }
        IpAddr::V6(v6) => {
            let prefix = match prefix_opt {
                Some(p) => p.parse::<u8>().map_err(|_| RulesError::InvalidCidr {
                    cidr: raw.to_owned(),
                    reason: format!("invalid IPv6 prefix length `{p}`"),
                })?,
                None => 128,
            };
            if prefix > 128 {
                return Err(RulesError::InvalidCidr {
                    cidr: raw.to_owned(),
                    reason: format!("IPv6 prefix length {prefix} exceeds 128"),
                });
            }
            let raw_bits = u128::from(v6);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            let net_v6 = Ipv6Addr::from(raw_bits & mask);
            if prefix >= 96
                && let Some(v4) = net_v6.to_ipv4_mapped()
            {
                return Ok(ParsedCidr::V4 {
                    net: v4,
                    prefix: prefix - 96,
                });
            }
            Ok(ParsedCidr::V6 {
                net: net_v6,
                prefix,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_and_tie_break_work_for_v4_and_v6() {
        let cfg = IpAclConfig {
            allow_cidrs: vec![
                "10.0.0.0/8".to_owned(),
                "10.1.2.3/32".to_owned(),
                "2001:db8::/32".to_owned(),
                "192.168.1.0/24".to_owned(),
            ],
            deny_cidrs: vec![
                "10.1.0.0/16".to_owned(),
                "2001:db8:dead::/48".to_owned(),
                "192.168.1.0/24".to_owned(),
            ],
            default_allow: false,
        };
        let acl = IpCidrAcl::compile(&cfg).unwrap();

        // /8 allow
        assert!(acl.is_allowed("10.2.0.1".parse().unwrap()));
        // /16 deny overrides /8 allow
        assert!(!acl.is_allowed("10.1.5.5".parse().unwrap()));
        // /32 allow overrides /16 deny
        assert!(acl.is_allowed("10.1.2.3".parse().unwrap()));
        // Exact tie on 192.168.1.0/24 -> deny wins
        assert!(!acl.is_allowed("192.168.1.50".parse().unwrap()));
        // IPv4-mapped IPv6 canonicalizes cleanly
        assert!(acl.is_allowed("::ffff:10.1.2.3".parse().unwrap()));
        // IPv6 /32 allow vs /48 deny
        assert!(acl.is_allowed("2001:db8:1::1".parse().unwrap()));
        assert!(!acl.is_allowed("2001:db8:dead::beef".parse().unwrap()));
        // Unmatched -> default_allow (false)
        assert!(!acl.is_allowed("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn ipv4_mapped_ipv6_cidrs_canonicalize_into_v4_trie() {
        let cfg = IpAclConfig {
            allow_cidrs: vec!["::ffff:10.0.0.0/104".to_owned()],
            deny_cidrs: vec![
                "::ffff:127.0.0.1/128".to_owned(),
                "::ffff:10.0.0.1/128".to_owned(),
            ],
            default_allow: true,
        };
        let acl = IpCidrAcl::compile(&cfg).unwrap();

        // `::ffff:127.0.0.1/128` blocks both IPv4-mapped IPv6 and native IPv4
        assert!(!acl.is_allowed("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!acl.is_allowed("127.0.0.1".parse().unwrap()));

        // `::ffff:10.0.0.0/104` (effective /8) allows both 10.1.2.3 and ::ffff:10.1.2.3,
        // while narrower ::ffff:10.0.0.1/128 (effective /32) denies both 10.0.0.1 and ::ffff:10.0.0.1
        assert!(acl.is_allowed("10.1.2.3".parse().unwrap()));
        assert!(acl.is_allowed("::ffff:10.1.2.3".parse().unwrap()));
        assert!(!acl.is_allowed("10.0.0.1".parse().unwrap()));
        assert!(!acl.is_allowed("::ffff:10.0.0.1".parse().unwrap()));

        // Broad `< 96` IPv6 deny `::/0` still covers `::ffff:...` unless overridden by a v4 rule
        let broad_cfg = IpAclConfig {
            allow_cidrs: vec!["10.0.0.0/8".to_owned()],
            deny_cidrs: vec!["::/0".to_owned()],
            default_allow: true,
        };
        let broad_acl = IpCidrAcl::compile(&broad_cfg).unwrap();
        assert!(broad_acl.is_allowed("::ffff:10.0.0.2".parse().unwrap()));
        assert!(!broad_acl.is_allowed("::ffff:8.8.8.8".parse().unwrap()));
        assert!(broad_acl.is_allowed("8.8.8.8".parse().unwrap()));
    }
}
