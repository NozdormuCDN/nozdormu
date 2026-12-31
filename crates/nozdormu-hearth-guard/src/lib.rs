#![forbid(unsafe_code)]
//! Startup Ed25519 runtime attestation guard (`hearthstone-attest/v1`).
//!
//! Verifies that Nozdormu server binaries (`nozdormu-edge`, `nozdormu-ctrl`,
//! `nozdormu-dns`, `nozdormu-k8s-ctrl`, and `nozdormu-pro`) are running inside
//! an official `hearthstone/runtime` container image by checking the signed
//! `/usr/share/hearth/release-attest.json` document and `/etc/os-release`.
//!
//! Enforcement is active in release builds (unless explicitly compiled with
//! `--cfg hearthstone_allow_non_hs`) and whenever `--cfg hearthstone_enforce`
//! is set. No runtime environment variable or CLI flag can bypass this check.

mod keys;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;

/// Protocol schema version supported by this verifier.
pub const ATTEST_SCHEMA: u32 = 1;

/// Domain-separation prefix prepended before canonical JSON claims.
pub const DOMAIN_RELEASE: &[u8] = b"hearthstone-attest-v1:release\n";

/// Default in-container path to the signed Hearthstone release attestation.
pub const DEFAULT_ATTEST_PATH: &str = "/usr/share/hearth/release-attest.json";

/// Default in-container path to `os-release`.
pub const DEFAULT_OS_RELEASE_PATH: &str = "/etc/os-release";

/// Expected product identifier for container runtime attestation.
pub const EXPECTED_PRODUCT: &str = "hearthstone-runtime";

/// Expected runtime mode for container attestation.
pub const EXPECTED_MODE: &str = "container";

/// Expected ABI for musl container runtime attestation.
pub const EXPECTED_ABI: &str = "musl";

/// Verified Hearthstone runtime metadata returned on startup success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRuntime {
    /// Key identifier used to verify the Ed25519 signature.
    pub key_id: String,
    /// Verified product name (e.g. `hearthstone-runtime`).
    pub product: String,
    /// Verified execution mode (`container`).
    pub mode: String,
    /// Verified base image series (e.g. `musl-3.25-r1`).
    pub series: String,
    /// Verified image semantic version.
    pub version: String,
    /// Verified target ABI (`musl`).
    pub abi: String,
    /// Verified target architecture (`amd64` or `arm64`).
    pub arch: String,
    /// Git revision baked into the attested base image.
    pub commit: String,
    /// Validity window start (Unix epoch seconds).
    pub not_before: i64,
    /// Validity window end (Unix epoch seconds).
    pub not_after: i64,
}

/// Structured attestation verification error with a stable error code.
#[derive(Debug, Error)]
#[error("{code}: {detail}")]
pub struct AttestError {
    /// Stable machine-readable error code (e.g. `HS_ATTEST_MISSING`).
    pub code: &'static str,
    /// Human-readable failure reason.
    pub detail: String,
}

impl AttestError {
    fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawEnvelope {
    schema: Option<u32>,
    key_id: Option<String>,
    claims: Option<Value>,
    sig: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TypedClaims {
    abi: String,
    arch: String,
    commit: String,
    mode: String,
    not_after: Option<i64>,
    not_before: i64,
    product: String,
    series: String,
    version: String,
}

/// Returns the expected Hearthstone `arch` string for the compiled target.
#[must_use]
pub const fn compile_target_arch() -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        "amd64"
    }
    #[cfg(target_arch = "aarch64")]
    {
        "arm64"
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        "unsupported"
    }
}

/// Returns whether startup enforcement is active for the current build profile.
#[must_use]
pub const fn is_enforcement_enabled() -> bool {
    cfg!(any(
        hearthstone_enforce,
        all(not(debug_assertions), not(hearthstone_allow_non_hs))
    ))
}

/// Enforces Hearthstone runtime attestation at service startup when enabled.
///
/// In debug/test builds without `--cfg hearthstone_enforce`, returns `Ok(None)`
/// so local host tests can execute binaries directly. In release builds (and
/// whenever `--cfg hearthstone_enforce` is set), verifies the default container
/// paths and returns `Err` on any mismatch or missing attestation.
///
/// # Errors
///
/// Returns an [`AttestError`] if attestation is missing, malformed, expired,
/// mismatched, or fails Ed25519 signature verification.
pub fn enforce_startup() -> Result<Option<VerifiedRuntime>, AttestError> {
    if !is_enforcement_enabled() {
        return Ok(None);
    }
    let now = current_unix_epoch()?;
    verify_paths(
        Path::new(DEFAULT_ATTEST_PATH),
        Path::new(DEFAULT_OS_RELEASE_PATH),
        keys::find_trusted_key,
        compile_target_arch(),
        now,
    )
    .map(Some)
}

/// Verifies Hearthstone runtime files at explicit paths against a key lookup.
///
/// # Errors
///
/// Returns an [`AttestError`] with a stable `HS_ATTEST_*` code on failure.
pub fn verify_paths<F>(
    attest_path: &Path,
    os_release_path: &Path,
    key_lookup: F,
    expected_arch: &str,
    now_epoch: i64,
) -> Result<VerifiedRuntime, AttestError>
where
    F: Fn(&str) -> Option<[u8; 32]>,
{
    let raw_attest = fs::read_to_string(attest_path).map_err(|err| {
        AttestError::new(
            "HS_ATTEST_MISSING",
            format!(
                "Hearthstone runtime attestation not readable at {}: {err}",
                attest_path.display()
            ),
        )
    })?;
    let verified = verify_document_json(&raw_attest, key_lookup, expected_arch, now_epoch)?;

    let os_release = fs::read_to_string(os_release_path).map_err(|err| {
        AttestError::new(
            "HS_ATTEST_OS_MISMATCH",
            format!("cannot read {}: {err}", os_release_path.display()),
        )
    })?;
    verify_os_release(&os_release, &verified.series)?;
    Ok(verified)
}

/// Verifies a raw `release-attest.json` document against a key lookup.
///
/// # Errors
///
/// Returns an [`AttestError`] with a stable `HS_ATTEST_*` code on failure.
pub fn verify_document_json<F>(
    raw_json: &str,
    key_lookup: F,
    expected_arch: &str,
    now_epoch: i64,
) -> Result<VerifiedRuntime, AttestError>
where
    F: Fn(&str) -> Option<[u8; 32]>,
{
    let env: RawEnvelope = serde_json::from_str(raw_json)
        .map_err(|err| AttestError::new("HS_ATTEST_MALFORMED", format!("invalid JSON: {err}")))?;

    match env.schema {
        Some(ATTEST_SCHEMA) => {}
        other => {
            return Err(AttestError::new(
                "HS_ATTEST_BAD_SCHEMA",
                format!("unsupported attestation schema: {other:?}"),
            ));
        }
    }

    let key_id = env
        .key_id
        .filter(|id| !id.is_empty())
        .ok_or_else(|| AttestError::new("HS_ATTEST_MALFORMED", "missing key_id"))?;

    let pub_bytes = key_lookup(&key_id).ok_or_else(|| {
        AttestError::new(
            "HS_ATTEST_UNKNOWN_KEY",
            format!("untrusted attestation key_id `{key_id}`"),
        )
    })?;

    let claims_val = env
        .claims
        .ok_or_else(|| AttestError::new("HS_ATTEST_MALFORMED", "missing claims object"))?;
    if !claims_val.is_object() {
        return Err(AttestError::new(
            "HS_ATTEST_MALFORMED",
            "claims must be a JSON object",
        ));
    }

    let sig_b64 = env
        .sig
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AttestError::new("HS_ATTEST_MALFORMED", "missing sig"))?;
    let sig_bytes = BASE64_STD.decode(sig_b64.as_bytes()).map_err(|err| {
        AttestError::new("HS_ATTEST_BAD_SIG", format!("invalid base64 sig: {err}"))
    })?;
    if sig_bytes.len() != 64 {
        return Err(AttestError::new(
            "HS_ATTEST_BAD_SIG",
            format!("unexpected Ed25519 signature length: {}", sig_bytes.len()),
        ));
    }

    let message = build_signing_message(&claims_val)?;
    UnparsedPublicKey::new(&ED25519, pub_bytes)
        .verify(&message, &sig_bytes)
        .map_err(|_| {
            AttestError::new("HS_ATTEST_BAD_SIG", "Ed25519 signature verification failed")
        })?;

    let claims: TypedClaims = serde_json::from_value(claims_val).map_err(|err| {
        AttestError::new(
            "HS_ATTEST_MALFORMED",
            format!("invalid claims fields: {err}"),
        )
    })?;
    verify_claims_policy(key_id, claims, expected_arch, now_epoch)
}

fn verify_claims_policy(
    key_id: String,
    claims: TypedClaims,
    expected_arch: &str,
    now_epoch: i64,
) -> Result<VerifiedRuntime, AttestError> {
    if claims.product != EXPECTED_PRODUCT {
        return Err(AttestError::new(
            "HS_ATTEST_WRONG_PRODUCT",
            format!(
                "unexpected product `{}` (expected `{EXPECTED_PRODUCT}`)",
                claims.product
            ),
        ));
    }
    if claims.mode != EXPECTED_MODE {
        return Err(AttestError::new(
            "HS_ATTEST_WRONG_MODE",
            format!(
                "unexpected mode `{}` (expected `{EXPECTED_MODE}`)",
                claims.mode
            ),
        ));
    }
    if claims.abi != EXPECTED_ABI {
        return Err(AttestError::new(
            "HS_ATTEST_WRONG_ABI",
            format!(
                "unexpected abi `{}` (expected `{EXPECTED_ABI}`)",
                claims.abi
            ),
        ));
    }
    if claims.arch != expected_arch {
        return Err(AttestError::new(
            "HS_ATTEST_ARCH_MISMATCH",
            format!(
                "attestation arch `{}` does not match binary arch `{expected_arch}`",
                claims.arch
            ),
        ));
    }

    let not_after = claims.not_after.ok_or_else(|| {
        AttestError::new(
            "HS_ATTEST_INVALID_WINDOW",
            "container attestation requires a bounded not_after timestamp",
        )
    })?;
    if not_after <= claims.not_before {
        return Err(AttestError::new(
            "HS_ATTEST_INVALID_WINDOW",
            format!(
                "not_after ({not_after}) <= not_before ({})",
                claims.not_before
            ),
        ));
    }
    if now_epoch < claims.not_before {
        return Err(AttestError::new(
            "HS_ATTEST_NOT_YET_VALID",
            format!(
                "current time ({now_epoch}) precedes not_before ({})",
                claims.not_before
            ),
        ));
    }
    if now_epoch > not_after {
        return Err(AttestError::new(
            "HS_ATTEST_EXPIRED",
            format!("current time ({now_epoch}) exceeds not_after ({not_after})"),
        ));
    }

    Ok(VerifiedRuntime {
        key_id,
        product: claims.product,
        mode: claims.mode,
        series: claims.series,
        version: claims.version,
        abi: claims.abi,
        arch: claims.arch,
        commit: claims.commit,
        not_before: claims.not_before,
        not_after,
    })
}

/// Builds the domain-separated canonical JSON signing input for `claims`.
///
/// # Errors
///
/// Returns `HS_ATTEST_MALFORMED` if canonical serialization fails.
pub fn build_signing_message(claims: &Value) -> Result<Vec<u8>, AttestError> {
    let canonical = canonicalize_value(claims);
    let body = serde_json::to_vec(&canonical).map_err(|err| {
        AttestError::new(
            "HS_ATTEST_MALFORMED",
            format!("failed canonicalizing claims: {err}"),
        )
    })?;
    let mut msg = Vec::with_capacity(DOMAIN_RELEASE.len() + body.len());
    msg.extend_from_slice(DOMAIN_RELEASE);
    msg.extend_from_slice(&body);
    Ok(msg)
}

fn canonicalize_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, Value> = map
                .iter()
                .map(|(k, v)| (k, canonicalize_value(v)))
                .collect();
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k.clone(), v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_value).collect()),
        other => other.clone(),
    }
}

fn verify_os_release(content: &str, expected_series: &str) -> Result<(), AttestError> {
    let mut id_ok = false;
    let mut version_ok = false;
    let expected_ver = format!("\"{expected_series}\"");
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed == "ID=hearthstone-runtime" {
            id_ok = true;
        } else if let Some(val) = trimmed.strip_prefix("VERSION_ID=")
            && (val == expected_series || val == expected_ver)
        {
            version_ok = true;
        }
    }
    if !id_ok || !version_ok {
        return Err(AttestError::new(
            "HS_ATTEST_OS_MISMATCH",
            format!(
                "/etc/os-release must match ID=hearthstone-runtime and VERSION_ID={expected_series}"
            ),
        ));
    }
    Ok(())
}

fn current_unix_epoch() -> Result<i64, AttestError> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| {
            AttestError::new(
                "HS_ATTEST_CLOCK",
                format!("system clock precedes unix epoch: {err}"),
            )
        })?;
    i64::try_from(dur.as_secs())
        .map_err(|_| AttestError::new("HS_ATTEST_CLOCK", "system clock overflows i64 unix seconds"))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;

    use super::*;

    const VECTORS_JSON: &str = include_str!("../tests/fixtures/test-vectors.json");

    fn load_fixture() -> (i64, HashMap<String, [u8; 32]>, Value) {
        let root: Value = serde_json::from_str(VECTORS_JSON)
            .unwrap_or_else(|e| panic!("invalid test-vectors.json: {e}"));
        let eval_now = root["evalNow"]
            .as_i64()
            .unwrap_or_else(|| panic!("missing evalNow"));
        let mut keys = HashMap::new();
        let trusted = root["trustedKeys"]
            .as_object()
            .unwrap_or_else(|| panic!("missing trustedKeys"));
        for (kid, entry) in trusted {
            let b64 = entry["rawBase64"]
                .as_str()
                .unwrap_or_else(|| panic!("missing rawBase64"));
            let raw = BASE64_STD
                .decode(b64.as_bytes())
                .unwrap_or_else(|e| panic!("bad base64: {e}"));
            let arr: [u8; 32] = raw
                .try_into()
                .unwrap_or_else(|_| panic!("expected 32-byte key"));
            keys.insert(kid.clone(), arr);
        }
        (eval_now, keys, root)
    }

    fn hex_encode(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    #[test]
    fn cross_language_positive_vectors_match_python_canonical_bytes_and_verify() {
        let (eval_now, keys, root) = load_fixture();
        let lookup = |kid: &str| keys.get(kid).copied();

        for (name, expected_arch, expected_series) in [
            ("validAmd64", "amd64", "musl-3.25-r1"),
            ("validArm64", "arm64", "musl-3.25-r1"),
            ("validRotatedKeyV2", "amd64", "musl-3.25-r2"),
        ] {
            let vec_obj = &root["vectors"][name];
            let doc_val = &vec_obj["document"];
            let expected_hex = vec_obj["canonicalSigningMessageHex"]
                .as_str()
                .unwrap_or_else(|| panic!("missing hex for {name}"));
            let computed = build_signing_message(&doc_val["claims"])
                .unwrap_or_else(|e| panic!("canonicalize {name} failed: {e}"));
            assert_eq!(
                hex_encode(&computed),
                expected_hex,
                "canonical signing bytes drifted from Python for {name}"
            );

            let doc_str =
                serde_json::to_string(doc_val).unwrap_or_else(|e| panic!("serialize {name}: {e}"));
            let verified = verify_document_json(&doc_str, lookup, expected_arch, eval_now)
                .unwrap_or_else(|e| panic!("vector {name} should verify: {e}"));
            assert_eq!(verified.arch, expected_arch);
            assert_eq!(verified.series, expected_series);
        }
    }

    #[test]
    fn cross_language_negative_vectors_fail_with_expected_codes() {
        let (eval_now, keys, root) = load_fixture();
        let lookup = |kid: &str| keys.get(kid).copied();

        for (name, arch) in [
            ("tamperedClaims", "amd64"),
            ("expired", "amd64"),
            ("unknownKey", "amd64"),
            ("archMismatch", "arm64"),
        ] {
            let vec_obj = &root["vectors"][name];
            let expected_code = vec_obj["expectedError"]
                .as_str()
                .unwrap_or_else(|| panic!("missing expectedError for {name}"));
            let doc_str = serde_json::to_string(&vec_obj["document"])
                .unwrap_or_else(|e| panic!("serialize {name}: {e}"));
            let Err(err) = verify_document_json(&doc_str, lookup, arch, eval_now) else {
                panic!("negative vector `{name}` must fail");
            };
            assert_eq!(err.code, expected_code, "wrong error code for {name}");
        }
    }

    #[test]
    fn verify_paths_enforces_os_release_consistency_and_missing_file_rejection() {
        let (eval_now, keys, root) = load_fixture();
        let lookup = |kid: &str| keys.get(kid).copied();

        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
        let attest_path = dir.path().join("release-attest.json");
        let os_release_path = dir.path().join("os-release");

        // Missing file -> HS_ATTEST_MISSING
        let Err(missing) = verify_paths(&attest_path, &os_release_path, lookup, "amd64", eval_now)
        else {
            panic!("missing attestation must fail");
        };
        assert_eq!(missing.code, "HS_ATTEST_MISSING");

        let valid_doc = serde_json::to_string_pretty(&root["vectors"]["validAmd64"]["document"])
            .unwrap_or_else(|e| panic!("serialize: {e}"));
        fs::write(&attest_path, valid_doc).unwrap_or_else(|e| panic!("write attest: {e}"));

        // Foreign OS release (Debian) -> HS_ATTEST_OS_MISMATCH
        fs::write(&os_release_path, "ID=debian\nVERSION_ID=\"13\"\n")
            .unwrap_or_else(|e| panic!("write os-release: {e}"));
        let Err(bad_os) = verify_paths(&attest_path, &os_release_path, lookup, "amd64", eval_now)
        else {
            panic!("foreign os-release must fail");
        };
        assert_eq!(bad_os.code, "HS_ATTEST_OS_MISMATCH");

        // Matching Hearthstone os-release -> OK
        fs::write(
            &os_release_path,
            "NAME=\"Hearthstone Runtime\"\nID=hearthstone-runtime\nVERSION_ID=\"musl-3.25-r1\"\n",
        )
        .unwrap_or_else(|e| panic!("write os-release: {e}"));
        let verified = verify_paths(&attest_path, &os_release_path, lookup, "amd64", eval_now)
            .unwrap_or_else(|e| panic!("matching paths must pass: {e}"));
        assert_eq!(verified.series, "musl-3.25-r1");
        assert_eq!(verified.arch, "amd64");
    }

    #[test]
    fn builtin_production_keys_include_primary_and_standby_and_exclude_test_keys() {
        let (_, test_keys, _) = load_fixture();
        let v1 = keys::find_trusted_key("hs-root-2026-v1")
            .unwrap_or_else(|| panic!("missing primary key hs-root-2026-v1"));
        let v2 = keys::find_trusted_key("hs-root-2026-v2")
            .unwrap_or_else(|| panic!("missing standby key hs-root-2026-v2"));
        assert_ne!(v1, [0u8; 32]);
        assert_ne!(v2, [0u8; 32]);
        assert_ne!(v1, v2);
        for (test_kid, test_raw) in &test_keys {
            assert!(
                keys::find_trusted_key(test_kid).is_none(),
                "test key_id `{test_kid}` must never be trusted in production"
            );
            assert_ne!(&v1, test_raw);
            assert_ne!(&v2, test_raw);
        }
    }
}
