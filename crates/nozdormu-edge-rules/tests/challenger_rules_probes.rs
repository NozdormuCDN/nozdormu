#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Gate 2 Challenger empirical probes for `nozdormu-edge-rules`:
//! - IPv4/IPv6 CIDR overlap & IPv4-mapped IPv6 `::ffff:127.0.0.1` ACL bypass check
//! - 64-shard GCRA cardinality saturation (10k distinct keys, bounded memory)
//! - HMAC-SHA256 URL Auth tampered signature, expired timestamp, TTL exceed, wrong param
//! - `dredge-chimera` backreference, negative lookahead, and capture edge cases

use std::net::{IpAddr, Ipv4Addr};

use http::{HeaderMap, Uri};
use nozdormu_edge_rules::{
    AclAction, EdgeRuleEngine, GcraRateLimiter, IpCidrAcl, RATE_LIMIT_SHARDS, UrlAuthDecision,
    UrlAuthVerifier, build_signed_path,
};
use nozdormu_proto::{
    EdgeRuleAction, EdgeRuleConfig, EdgeUrlAuthConfig, IpAclConfig, RateLimitConfig, RateLimitKey,
    SecretText, UrlAuthMode,
};

#[test]
fn acl_handles_ipv4_ipv6_overlap_and_blocks_ipv4_mapped_bypass() {
    // IPv4 deny rule `127.0.0.1/32` must also deny IPv4-mapped `::ffff:127.0.0.1`
    let acl_v4 = IpCidrAcl::compile(&IpAclConfig {
        allow_cidrs: vec!["0.0.0.0/0".to_owned(), "::/0".to_owned()],
        deny_cidrs: vec!["127.0.0.1/32".to_owned()],
        default_allow: true,
    })
    .unwrap();
    assert_eq!(
        acl_v4.evaluate("127.0.0.1".parse().unwrap()),
        AclAction::Deny
    );
    assert_eq!(
        acl_v4.evaluate("::ffff:127.0.0.1".parse().unwrap()),
        AclAction::Deny
    );
}

#[test]
fn gcra_shard_cardinality_stays_strictly_bounded_under_10k_keys() {
    let cap_per_shard = 16usize;
    let limiter = GcraRateLimiter::with_shard_capacity(
        RateLimitConfig {
            requests_per_sec: 100,
            burst: 5,
            key_by: RateLimitKey::ClientIp,
        },
        cap_per_shard,
    );
    let headers = HeaderMap::new();
    for i in 0u32..10_000 {
        let ip = IpAddr::V4(Ipv4Addr::from(0x0b00_0000 + i));
        let _ = limiter.check(ip, &headers);
    }
    assert!(
        limiter.tracked_keys() <= RATE_LIMIT_SHARDS * cap_per_shard,
        "tracked keys {} exceeded bound {}",
        limiter.tracked_keys(),
        RATE_LIMIT_SHARDS * cap_per_shard
    );
}

#[test]
fn url_auth_rejects_tampered_sig_expired_excess_ttl_and_wrong_param() {
    let secret = b"super-secret-url-auth";
    let cfg = EdgeUrlAuthConfig {
        secret_id: "key-1".to_owned(),
        secret: SecretText::new("super-secret-url-auth"),
        ttl_secs: 300,
        param_name: "token".to_owned(),
        sign_mode: UrlAuthMode::HmacSha256Base64Url,
    };
    let verifier = UrlAuthVerifier::new(&cfg);
    let now = 1_700_000_000u64;

    let valid = build_signed_path(
        secret,
        "/media/video.m3u8",
        now + 120,
        "token",
        UrlAuthMode::HmacSha256Base64Url,
    );
    assert_eq!(
        verifier.verify_uri_at(&valid.parse::<Uri>().unwrap(), now),
        UrlAuthDecision::Valid
    );

    // Expired timestamp
    assert_eq!(
        verifier.verify_uri_at(&valid.parse::<Uri>().unwrap(), now + 121),
        UrlAuthDecision::Expired
    );

    // Future exp exceeding ttl_secs
    let too_far = build_signed_path(
        secret,
        "/media/video.m3u8",
        now + 301,
        "token",
        UrlAuthMode::HmacSha256Base64Url,
    );
    assert_eq!(
        verifier.verify_uri_at(&too_far.parse::<Uri>().unwrap(), now),
        UrlAuthDecision::Expired
    );

    // Wrong query param name
    let wrong_param = valid.replace("token=", "sig=");
    assert_eq!(
        verifier.verify_uri_at(&wrong_param.parse::<Uri>().unwrap(), now),
        UrlAuthDecision::MissingOrMalformed
    );

    // Tampered signature byte (valid base64url 32-byte length, wrong HMAC)
    let mut tampered = valid.clone();
    let last_char = tampered.pop().unwrap();
    tampered.push(if last_char == 'A' { 'B' } else { 'A' });
    // Wait: query ends with &exp=..., so flip a char right before &exp=
    let tampered_sig = valid.replacen("&exp=", "A&exp=", 1);
    let _ = tampered;
    assert_ne!(
        verifier.verify_uri_at(&tampered_sig.parse::<Uri>().unwrap(), now),
        UrlAuthDecision::Valid
    );

    // Exact valid-length base64url signature flip
    let prefix = "/media/video.m3u8?token=";
    let rest = valid.strip_prefix(prefix).unwrap();
    let (sig_part, tail) = rest.split_once('&').unwrap();
    let mut chars: Vec<char> = sig_part.chars().collect();
    chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
    let flipped: String = chars.into_iter().collect();
    let flipped_uri: Uri = format!("{prefix}{flipped}&{tail}").parse().unwrap();
    assert_eq!(
        verifier.verify_uri_at(&flipped_uri, now),
        UrlAuthDecision::InvalidSignature
    );
}

#[test]
fn dredge_chimera_backreference_lookaround_and_literal_dollar_edge_cases() {
    let rules = vec![
        EdgeRuleConfig {
            id: 1,
            priority: 10,
            match_host: None,
            path_regex: r"^/dup/([a-z]+)/\1$".to_owned(),
            caseless: false,
            action: EdgeRuleAction::RewritePath {
                template: "/dedup/$1/$$literal".to_owned(),
            },
        },
        EdgeRuleConfig {
            id: 2,
            priority: 20,
            match_host: None,
            path_regex: r"^/(?!admin/)public/([0-9]+)$".to_owned(),
            caseless: false,
            action: EdgeRuleAction::SetResponseHeader {
                name: "x-matched-lookahead".to_owned(),
                value: "yes".to_owned(),
            },
        },
    ];

    let engine = EdgeRuleEngine::compile(&rules).unwrap();

    // Backreference matches `/dup/foo/foo` and rewrites with `$1` and `$$`
    let out_match = engine.evaluate("cdn.example.com", &"/dup/foo/foo".parse().unwrap());
    assert_eq!(
        out_match
            .rewritten_uri
            .as_ref()
            .map(ToString::to_string)
            .as_deref(),
        Some("/dedup/foo/$literal")
    );

    // Backreference does NOT match `/dup/foo/bar`
    let out_nomatch = engine.evaluate("cdn.example.com", &"/dup/foo/bar".parse().unwrap());
    assert!(out_nomatch.rewritten_uri.is_none());

    // Lookahead rule matches `/public/42`
    let out_la = engine.evaluate("cdn.example.com", &"/public/42".parse().unwrap());
    assert_eq!(out_la.set_response_headers.len(), 1);

    // Invalid regex rejected cleanly at compile time
    let bad = EdgeRuleEngine::compile(&[EdgeRuleConfig {
        id: 99,
        priority: 1,
        match_host: None,
        path_regex: "([unclosed".to_owned(),
        caseless: false,
        action: EdgeRuleAction::BypassCache,
    }]);
    assert!(bad.is_err());
}
