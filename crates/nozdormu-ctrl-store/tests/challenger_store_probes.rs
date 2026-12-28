#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Gate 2 Challenger empirical probes for `nozdormu-ctrl-store`:
//! - `EnvelopeCipher` tampered ciphertext, tampered tag, tampered nonce, wrong AAD, unknown key ID
//! - `RedbCtrlStore` restart persistence & strictly monotonic `Revision` recovery across reopen

use nozdormu_ctrl_store::{
    CtrlStore, DeltaResult, EnvelopeCipher, RedbCtrlStore, SecretAad, StoreError,
};
use nozdormu_proto::{
    CachePolicyConfig, CompressionConfig, IpAclConfig, PurgeKind, PurgeMode, PurgeRequest,
    Revision, SecretText, SiteConfig, SiteId, SiteWafBinding, TenantId, UpstreamPoolId,
};
use tempfile::TempDir;

fn make_site(id: &str) -> SiteConfig {
    SiteConfig {
        automatic_https: std::collections::BTreeMap::new(),
        id: SiteId::new(id),
        tenant_id: TenantId::new("t1"),
        hosts: vec![format!("{id}.example.com")],
        upstream_pool: UpstreamPoolId::new("pool-1"),
        origin_shield: None,
        cache_policy: CachePolicyConfig::default(),
        rules: Vec::new(),
        acl: IpAclConfig::default(),
        rate_limit: None,
        url_auth: None,
        compression: CompressionConfig::default(),
        waf: SiteWafBinding::default(),
        h3_alt_svc: false,
    }
}

#[test]
fn envelope_cipher_rejects_tampered_ciphertext_nonce_and_wrong_aad() {
    let cipher = EnvelopeCipher::new(7, [0xA5u8; 32]).unwrap();
    let aad = SecretAad::certificate_key("tenant-1", "cert-9");
    let blob = cipher
        .seal_text(aad, &SecretText::new("-----BEGIN PRIVATE KEY-----"))
        .unwrap();

    // 1. Tamper first byte of ciphertext
    let mut bad_ct = blob.clone();
    bad_ct.ciphertext[0] ^= 0x01;
    assert!(matches!(
        cipher.open(aad, &bad_ct),
        Err(StoreError::Crypto(_))
    ));

    // 2. Tamper last byte (GCM auth tag)
    let mut bad_tag = blob.clone();
    let last = bad_tag.ciphertext.len() - 1;
    bad_tag.ciphertext[last] ^= 0x80;
    assert!(matches!(
        cipher.open(aad, &bad_tag),
        Err(StoreError::Crypto(_))
    ));

    // 3. Truncated ciphertext (< tag_len)
    let mut trunc = blob.clone();
    trunc.ciphertext.truncate(8);
    assert!(matches!(
        cipher.open(aad, &trunc),
        Err(StoreError::Crypto(_))
    ));

    // 4. Tampered nonce
    let mut bad_nonce = blob.clone();
    bad_nonce.nonce[11] ^= 0xFF;
    assert!(matches!(
        cipher.open(aad, &bad_nonce),
        Err(StoreError::Crypto(_))
    ));

    // 5. Wrong AAD (different entity_id, entity_kind, tenant_id)
    assert!(matches!(
        cipher.open(SecretAad::certificate_key("tenant-1", "cert-10"), &blob),
        Err(StoreError::Crypto(_))
    ));
    assert!(matches!(
        cipher.open(SecretAad::site_url_auth("tenant-1", "cert-9"), &blob),
        Err(StoreError::Crypto(_))
    ));
    assert!(matches!(
        cipher.open(SecretAad::certificate_key("tenant-2", "cert-9"), &blob),
        Err(StoreError::Crypto(_))
    ));

    // 6. Unknown key_id
    let mut bad_kid = blob;
    bad_kid.key_id = 999;
    assert!(matches!(
        cipher.open(aad, &bad_kid),
        Err(StoreError::UnknownKeyId(999))
    ));
}

#[tokio::test]
async fn redb_store_persists_state_and_monotonic_revision_across_reopen() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("persist.redb");
    let cipher = EnvelopeCipher::new(1, [0x3Cu8; 32]).unwrap();

    let rev_before_close = {
        let store = RedbCtrlStore::open(&db_path).await.unwrap();
        let r1 = store.upsert_site(make_site("s1")).await.unwrap();
        let r2 = store.upsert_site(make_site("s2")).await.unwrap();
        let r3 = store
            .record_purge(PurgeRequest {
                id: 1,
                site_id: SiteId::new("s1"),
                kind: PurgeKind::EntireSite,
                mode: PurgeMode::Delete,
                issued_at_ms: 1_700_000_000_000,
            })
            .await
            .unwrap();
        let r4 = store
            .delete_site(&SiteId::new("s2"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r1, Revision::new(1));
        assert_eq!(r2, Revision::new(2));
        assert_eq!(r3, Revision::new(3));
        assert_eq!(r4, Revision::new(4));
        r4
    };

    // Reopen database and verify monotonic revision continues at 5 and history is intact
    let reopened = RedbCtrlStore::open(&db_path).await.unwrap();
    assert_eq!(reopened.current_revision().await.unwrap(), rev_before_close);
    assert!(
        reopened
            .get_site(&SiteId::new("s1"))
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        reopened
            .get_site(&SiteId::new("s2"))
            .await
            .unwrap()
            .is_none()
    );

    let deltas = reopened
        .list_events_since(Revision::new(1), &cipher)
        .await
        .unwrap();
    match deltas {
        DeltaResult::Deltas(evs) => {
            assert_eq!(evs.len(), 3);
            assert_eq!(evs[0].revision, Revision::new(2));
            assert_eq!(evs[1].revision, Revision::new(3));
            assert_eq!(evs[2].revision, Revision::new(4));
        }
        DeltaResult::SnapshotRequired => panic!("expected deltas after reopen"),
    }

    let r5 = reopened.upsert_site(make_site("s3")).await.unwrap();
    assert_eq!(r5, Revision::new(5));
}

#[test]
fn ml_kem_1024_boundary_key_truncation_extension_mismatched_ek_dk_and_swapped_ct() {
    use nozdormu_ctrl_store::ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM;

    let (cipher_a, key_a) = EnvelopeCipher::generate_kem_1024(1).unwrap();
    let (_cipher_b, key_b) = EnvelopeCipher::generate_kem_1024(2).unwrap();
    assert_eq!(key_a.len(), 4744);

    // 1. Truncated (4743B) & extended (4745B) NOZKEMK1 payloads rejected cleanly.
    assert!(matches!(
        EnvelopeCipher::from_kem_1024_bytes(1, &key_a[..4743]),
        Err(StoreError::Crypto(_))
    ));
    let mut extended = key_a.to_vec();
    extended.push(0x00);
    assert_eq!(extended.len(), 4745);
    assert!(matches!(
        EnvelopeCipher::from_kem_1024_bytes(1, &extended),
        Err(StoreError::Crypto(_))
    ));

    // 2. Wrong magic header with exact 4744B length rejected cleanly.
    let mut wrong_magic = key_a.to_vec();
    wrong_magic[..8].copy_from_slice(b"NOZSNAP2");
    assert!(matches!(
        EnvelopeCipher::from_kem_1024_bytes(1, &wrong_magic),
        Err(StoreError::Crypto(_))
    ));
    let all_zeros = vec![0u8; 4744];
    assert!(matches!(
        EnvelopeCipher::from_kem_1024_bytes(1, &all_zeros),
        Err(StoreError::Crypto(_))
    ));

    // 3. Mismatched ek (from A) + dk (from B) pair: either rejected at parse OR open fails AEAD cleanly.
    let mut mismatched = Vec::with_capacity(4744);
    mismatched.extend_from_slice(&key_a[..8 + 1568]);
    mismatched.extend_from_slice(&key_b[8 + 1568..]);
    assert_eq!(mismatched.len(), 4744);
    let aad = SecretAad::certificate_key("t-probe", "cert-mismatch");
    if let Ok(bad_pair_cipher) = EnvelopeCipher::from_kem_1024_bytes(1, &mismatched) {
        let sealed = bad_pair_cipher.seal(aad, b"top-secret").unwrap();
        assert!(
            matches!(
                bad_pair_cipher.open(aad, &sealed),
                Err(StoreError::Crypto(_))
            ),
            "mismatched ek/dk pair MUST fail decapsulation/AEAD authentication"
        );
    }

    // 4. Corrupted byte inside ek (offset 8+100) and dk (offset 8+1568+100) must fail cleanly without panic.
    for offset in [8 + 100, 8 + 1568 + 100] {
        let mut corrupted = key_a.to_vec();
        corrupted[offset] ^= 0xFF;
        if let Ok(corrupt_cipher) = EnvelopeCipher::from_kem_1024_bytes(1, &corrupted)
            && let Ok(sealed) = corrupt_cipher.seal(aad, b"corrupt-probe")
        {
            assert!(
                matches!(
                    corrupt_cipher.open(aad, &sealed),
                    Err(StoreError::Crypto(_))
                ),
                "corrupted key byte at offset {offset} must fail open"
            );
        }
    }

    // 5. Swapped kem_ciphertext / hkdf_salt / nonce across two SealedBlobs with identical key_id & AAD.
    let blob1 = cipher_a.seal(aad, b"payload-one").unwrap();
    let blob2 = cipher_a.seal(aad, b"payload-two").unwrap();
    assert_eq!(
        blob1.algorithm.as_deref(),
        Some(ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM)
    );

    let mut swap_ct = blob1.clone();
    swap_ct.kem_ciphertext = blob2.kem_ciphertext.clone();
    assert!(matches!(
        cipher_a.open(aad, &swap_ct),
        Err(StoreError::Crypto(_))
    ));

    let mut swap_salt = blob1.clone();
    swap_salt.hkdf_salt = blob2.hkdf_salt.clone();
    assert!(matches!(
        cipher_a.open(aad, &swap_salt),
        Err(StoreError::Crypto(_))
    ));

    let mut swap_nonce = blob1.clone();
    swap_nonce.nonce = blob2.nonce;
    assert!(matches!(
        cipher_a.open(aad, &swap_nonce),
        Err(StoreError::Crypto(_))
    ));
}

#[test]
fn ml_kem_1024_empty_and_large_payload_and_debug_redaction() {
    let (cipher, _key_bytes) = EnvelopeCipher::generate_kem_1024(1).unwrap();
    let aad = SecretAad::site_url_auth("t-edge", "site-empty-large");

    // 1. Empty byte slice & empty SecretText roundtrip cleanly.
    let empty_blob = cipher.seal(aad, b"").unwrap();
    assert_eq!(cipher.open(aad, &empty_blob).unwrap().as_slice(), b"");

    let empty_text_blob = cipher.seal_text(aad, &SecretText::new("")).unwrap();
    assert_eq!(
        cipher
            .open_text(aad, &empty_text_blob)
            .unwrap()
            .expose_secret(),
        ""
    );

    // 2. Large payload (2 MiB) roundtrips cleanly.
    let large_plain: Vec<u8> = (0..2 * 1024 * 1024)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let large_blob = cipher.seal(aad, &large_plain).unwrap();
    let opened = cipher.open(aad, &large_blob).unwrap();
    assert_eq!(opened.as_slice(), large_plain.as_slice());

    // 3. Debug formatting must redact secret material.
    let secret_marker = "SUPER_SECRET_SHOULD_NEVER_APPEAR_IN_DEBUG";
    let secret_blob = cipher
        .seal_text(aad, &SecretText::new(secret_marker))
        .unwrap();
    let dbg = format!("{secret_blob:?}");
    assert!(!dbg.contains(secret_marker));
    assert!(dbg.contains("ciphertext_len"));
    assert!(dbg.contains("kem_ciphertext_len: Some(1568)"));
    assert!(dbg.contains("hkdf_salt_len: Some(16)"));
    assert!(dbg.contains("\"[12 bytes]\""));
}

#[test]
fn ml_kem_1024_concurrent_seal_open_across_threads() {
    use std::collections::HashSet;
    use std::sync::Arc;

    let legacy_raw = [0x6Bu8; 32];
    let (prev_cipher, prev_key) = EnvelopeCipher::generate_kem_1024(1).unwrap();
    let (base_cipher, _cur_key) = EnvelopeCipher::generate_kem_1024(2).unwrap();
    let cipher = Arc::new(
        base_cipher
            .with_previous_kem_1024(1, &prev_key)
            .unwrap()
            .with_legacy_symmetric_key(2, legacy_raw)
            .unwrap(),
    );
    let legacy_cipher = EnvelopeCipher::new(2, legacy_raw).unwrap();
    let legacy_aad = SecretAad::site_url_auth("t-conc", "legacy");
    let legacy_blob = legacy_cipher.seal(legacy_aad, b"legacy-shared").unwrap();
    let prev_aad = SecretAad::certificate_key("t-conc", "prev");
    let prev_blob = prev_cipher.seal(prev_aad, b"prev-shared").unwrap();

    let results: Vec<Vec<([u8; 12], Vec<u8>)>> = std::thread::scope(|s| {
        let mut handles = Vec::new();
        for tid in 0..8usize {
            let cipher = Arc::clone(&cipher);
            let legacy_blob = legacy_blob.clone();
            let prev_blob = prev_blob.clone();
            handles.push(s.spawn(move || {
                let mut seen = Vec::with_capacity(25);
                for iter in 0..25usize {
                    let cert_id = format!("cert-{tid}-{iter}");
                    let aad = SecretAad::certificate_key("t-conc", &cert_id);
                    let msg = format!("thread-{tid}-iter-{iter}-payload");
                    let blob = cipher.seal(aad, msg.as_bytes()).unwrap();
                    assert_eq!(blob.key_id, 2);
                    let plain = cipher.open(aad, &blob).unwrap();
                    assert_eq!(plain.as_slice(), msg.as_bytes());
                    assert_eq!(
                        cipher.open(legacy_aad, &legacy_blob).unwrap().as_slice(),
                        b"legacy-shared"
                    );
                    assert_eq!(
                        cipher.open(prev_aad, &prev_blob).unwrap().as_slice(),
                        b"prev-shared"
                    );
                    seen.push((blob.nonce, blob.kem_ciphertext.unwrap()));
                }
                seen
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    let mut unique_nonces = HashSet::new();
    let mut unique_kem_cts = HashSet::new();
    for thread_items in results {
        for (nonce, kem_ct) in thread_items {
            assert!(
                unique_nonces.insert(nonce),
                "duplicate nonce across threads"
            );
            assert!(
                unique_kem_cts.insert(kem_ct),
                "duplicate kem_ciphertext across threads"
            );
        }
    }
    assert_eq!(unique_nonces.len(), 200);
    assert_eq!(unique_kem_cts.len(), 200);
}

#[test]
fn ml_kem_1024_and_legacy_symmetric_same_key_id_coexistence_and_confusion_probes() {
    use nozdormu_ctrl_store::ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM;

    let legacy_raw = [0x4Cu8; 32];
    let legacy_only = EnvelopeCipher::new(1, legacy_raw).unwrap();
    let aad = SecretAad::site_url_auth("t-coexist", "site-1");
    let legacy_blob = legacy_only
        .seal_text(aad, &SecretText::new("legacy-secret-kid-1"))
        .unwrap();

    // Without registering legacy symmetric key_id=1, KEM cipher with primary_key_id=1 must return UnknownKeyId(1).
    let (kem_only, kem_bytes) = EnvelopeCipher::generate_kem_1024(1).unwrap();
    assert!(matches!(
        kem_only.open_text(aad, &legacy_blob),
        Err(StoreError::UnknownKeyId(1))
    ));

    // Same key_id=1 collision in KEM namespace is still rejected, while legacy symmetric key_id=1 is accepted.
    let (kem_base, _) = EnvelopeCipher::generate_kem_1024(1).unwrap();
    assert!(matches!(
        kem_base.with_previous_kem_1024(1, &kem_bytes),
        Err(StoreError::InvalidInput(_))
    ));

    let dual = kem_only.with_legacy_symmetric_key(1, legacy_raw).unwrap();
    assert_eq!(
        dual.open_text(aad, &legacy_blob).unwrap().expose_secret(),
        "legacy-secret-kid-1"
    );

    let kem_blob = dual
        .seal_text(aad, &SecretText::new("pqc-secret-kid-1"))
        .unwrap();
    assert_eq!(kem_blob.key_id, 1);
    assert_eq!(
        kem_blob.algorithm.as_deref(),
        Some(ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM)
    );
    assert_eq!(
        dual.open_text(aad, &kem_blob).unwrap().expose_secret(),
        "pqc-secret-kid-1"
    );

    // Cross-namespace confusion probes must all fail cleanly with StoreError::Crypto.
    // A: Strip KEM metadata from KEM blob so it routes to symmetric key_id=1
    let mut stripped_kem = kem_blob.clone();
    stripped_kem.algorithm = None;
    stripped_kem.kem_ciphertext = None;
    stripped_kem.hkdf_salt = None;
    assert!(matches!(
        dual.open(aad, &stripped_kem),
        Err(StoreError::Crypto(_))
    ));

    // B: Legacy blob tagged with KEM algorithm (missing kem_ciphertext/hkdf_salt)
    let mut upgraded_fake = legacy_blob.clone();
    upgraded_fake.algorithm = Some(ALG_ML_KEM_1024_HKDF_SHA384_AES_256_GCM.to_owned());
    assert!(matches!(
        dual.open(aad, &upgraded_fake),
        Err(StoreError::Crypto(_))
    ));

    // C: Legacy blob with stray hkdf_salt but no kem_ciphertext
    let mut stray_salt = legacy_blob.clone();
    stray_salt.hkdf_salt = Some(vec![0u8; 16]);
    assert!(matches!(
        dual.open(aad, &stray_salt),
        Err(StoreError::Crypto(_))
    ));

    // D: KEM blob downgraded to algorithm = Some("aes-256-gcm")
    let mut downgraded = kem_blob;
    downgraded.algorithm = Some("aes-256-gcm".to_owned());
    assert!(matches!(
        dual.open(aad, &downgraded),
        Err(StoreError::Crypto(_))
    ));
}
