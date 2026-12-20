use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use proptest::prelude::*;
use vault_core::{
    AlgorithmParams, CipherAlgorithm, CipherEngine, CipherInput, CipherUsage, CoreError, Seal,
    SealInitConfig, SealState, SecretBytes,
};
use vault_crypto::{
    aead::{Aes256GcmSivEngine, CipherRegistry, HkdfAes256GcmEngine, XChaCha20Poly1305Engine},
    envelope::{
        decode_binary, decode_rest, encode_binary, encode_rest, ENVELOPE_FORMAT_VERSION,
        REST_PREFIX,
    },
    seal::ShamirSeal,
};
use uuid::Uuid;

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(fut);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(val) => val,
        Poll::Pending => panic!("future unexpectedly returned Pending"),
    }
}

fn all_algorithms() -> [CipherAlgorithm; 3] {
    [
        CipherAlgorithm::HkdfAes256Gcm,
        CipherAlgorithm::Aes256GcmSiv,
        CipherAlgorithm::XChaCha20Poly1305,
    ]
}

fn expected_nonce_len(alg: CipherAlgorithm) -> usize {
    match alg {
        CipherAlgorithm::HkdfAes256Gcm | CipherAlgorithm::Aes256GcmSiv => 12,
        CipherAlgorithm::XChaCha20Poly1305 => 24,
        CipherAlgorithm::FpeFf1 => panic!("FF1 has no nonce"),
    }
}

fn sample_dek(byte: u8) -> SecretBytes {
    SecretBytes::from_slice(&[byte; 32])
}

#[test]
fn roundtrip_all_algorithms_with_and_without_aad() {
    let registry = CipherRegistry::new_default();
    let ns_id = Uuid::from_u128(1);
    let key_spec_id = Uuid::from_u128(2);
    let dek = sample_dek(0x42);
    let params = AlgorithmParams::None;
    let plaintext = b"vault confidential payload";

    for alg in all_algorithms() {
        let engine = registry.get(alg).expect("default registry has algorithm");
        assert_eq!(engine.algorithm(), alg);

        for aad in [None, Some(b"tenant=acme;col=ssn".as_slice())] {
            for usage in [CipherUsage::Direct, CipherUsage::DataKey] {
                let enc_in = CipherInput {
                    namespace_id: ns_id,
                    key_spec_id,
                    version: 3,
                    dek: &dek,
                    payload: plaintext,
                    aad_or_tweak: aad,
                    usage,
                    explicit_version: None,
                    params: &params,
                };
                let out = engine.encrypt(&enc_in).expect("encrypt should succeed");
                assert_eq!(out.key_version, 3);

                let parsed = decode_binary(&out.bytes).expect("envelope should decode");
                assert_eq!(parsed.algorithm, alg);
                assert_eq!(parsed.usage, usage);
                assert_eq!(parsed.key_version, 3);
                assert_eq!(parsed.salt.len(), 32);
                assert_eq!(parsed.nonce.len(), expected_nonce_len(alg));
                assert_eq!(parsed.ciphertext_and_tag.len(), plaintext.len() + 16);

                let meta = engine
                    .inspect_ciphertext(&out.bytes)
                    .expect("inspect should succeed")
                    .expect("AEAD ciphertext has metadata");
                assert_eq!(meta.version, 3);
                assert_eq!(meta.usage, usage);

                let dec_in = CipherInput {
                    namespace_id: ns_id,
                    key_spec_id,
                    version: 3,
                    dek: &dek,
                    payload: &out.bytes,
                    aad_or_tweak: aad,
                    usage,
                    explicit_version: Some(3),
                    params: &params,
                };
                let recovered = engine.decrypt(&dec_in).expect("decrypt should succeed");
                assert_eq!(recovered.as_bytes(), plaintext);
            }
        }
    }
}

#[test]
fn empty_plaintext_and_exact_64kib_roundtrip() {
    let registry = CipherRegistry::new_default();
    let ns_id = Uuid::from_u128(10);
    let key_spec_id = Uuid::from_u128(20);
    let dek = sample_dek(0x77);
    let params = AlgorithmParams::None;
    let payload_64k = vec![0x5Au8; 65_536];

    for alg in all_algorithms() {
        let engine = registry.get(alg).unwrap();
        for plaintext in [&[][..], &payload_64k[..]] {
            let out = engine
                .encrypt(&CipherInput {
                    namespace_id: ns_id,
                    key_spec_id,
                    version: 1,
                    dek: &dek,
                    payload: plaintext,
                    aad_or_tweak: Some(b"boundary-check"),
                    usage: CipherUsage::Direct,
                    explicit_version: None,
                    params: &params,
                })
                .expect("encrypt should succeed");

            let recovered = engine
                .decrypt(&CipherInput {
                    namespace_id: ns_id,
                    key_spec_id,
                    version: 1,
                    dek: &dek,
                    payload: &out.bytes,
                    aad_or_tweak: Some(b"boundary-check"),
                    usage: CipherUsage::Direct,
                    explicit_version: Some(1),
                    params: &params,
                })
                .expect("decrypt should succeed");

            assert_eq!(recovered.as_bytes(), plaintext);
        }
    }
}

#[test]
fn single_bit_flip_fails_every_section() {
    let registry = CipherRegistry::new_default();
    let ns_id = Uuid::from_u128(3);
    let key_spec_id = Uuid::from_u128(4);
    let dek = sample_dek(0x99);
    let params = AlgorithmParams::None;
    let plaintext = b"tamper-detection-payload-32bytes";

    for alg in all_algorithms() {
        let engine = registry.get(alg).unwrap();
        let out = engine
            .encrypt(&CipherInput {
                namespace_id: ns_id,
                key_spec_id,
                version: 5,
                dek: &dek,
                payload: plaintext,
                aad_or_tweak: Some(b"aad"),
                usage: CipherUsage::Direct,
                explicit_version: None,
                params: &params,
            })
            .unwrap();

        let nonce_len = expected_nonce_len(alg);
        let salt_start = 8;
        let nonce_len_idx = salt_start + 32;
        let nonce_start = nonce_len_idx + 1;
        let commit_start = nonce_start + nonce_len;
        let ct_start = commit_start + 32;
        let tag_start = out.bytes.len() - 16;

        let positions = [
            ("format_version", 0),
            ("alg_id", 1),
            ("usage", 2),
            ("key_version", 6),
            ("salt_len", 7),
            ("salt", salt_start + 15),
            ("nonce_len", nonce_len_idx),
            ("nonce", nonce_start + 3),
            ("commit_tag", commit_start + 10),
            ("ciphertext", ct_start + 4),
            ("aead_tag", tag_start + 8),
        ];

        for (label, idx) in positions {
            let mut mutated = out.bytes.clone();
            mutated[idx] ^= 0x01;
            let res = engine.decrypt(&CipherInput {
                namespace_id: ns_id,
                key_spec_id,
                version: 5,
                dek: &dek,
                payload: &mutated,
                aad_or_tweak: Some(b"aad"),
                usage: CipherUsage::Direct,
                explicit_version: None,
                params: &params,
            });
            assert!(res.is_err(), "{alg:?}: flipping {label} (byte {idx}) must fail");
        }
    }
}

#[test]
fn cross_namespace_keyspec_version_and_aad_fail() {
    let registry = CipherRegistry::new_default();
    let ns_a = Uuid::from_u128(100);
    let ns_b = Uuid::from_u128(200);
    let spec_a = Uuid::from_u128(300);
    let spec_b = Uuid::from_u128(400);
    let dek = sample_dek(0x55);
    let params = AlgorithmParams::None;

    for alg in all_algorithms() {
        let engine = registry.get(alg).unwrap();
        let out = engine
            .encrypt(&CipherInput {
                namespace_id: ns_a,
                key_spec_id: spec_a,
                version: 1,
                dek: &dek,
                payload: b"secret",
                aad_or_tweak: Some(b"correct-aad"),
                usage: CipherUsage::Direct,
                explicit_version: None,
                params: &params,
            })
            .unwrap();

        // Cross namespace
        assert!(engine
            .decrypt(&CipherInput {
                namespace_id: ns_b,
                key_spec_id: spec_a,
                version: 1,
                dek: &dek,
                payload: &out.bytes,
                aad_or_tweak: Some(b"correct-aad"),
                usage: CipherUsage::Direct,
                explicit_version: None,
                params: &params,
            })
            .is_err());

        // Cross key spec
        assert!(engine
            .decrypt(&CipherInput {
                namespace_id: ns_a,
                key_spec_id: spec_b,
                version: 1,
                dek: &dek,
                payload: &out.bytes,
                aad_or_tweak: Some(b"correct-aad"),
                usage: CipherUsage::Direct,
                explicit_version: None,
                params: &params,
            })
            .is_err());

        // Cross version
        assert!(engine
            .decrypt(&CipherInput {
                namespace_id: ns_a,
                key_spec_id: spec_a,
                version: 2,
                dek: &dek,
                payload: &out.bytes,
                aad_or_tweak: Some(b"correct-aad"),
                usage: CipherUsage::Direct,
                explicit_version: None,
                params: &params,
            })
            .is_err());

        // Wrong AAD
        assert!(engine
            .decrypt(&CipherInput {
                namespace_id: ns_a,
                key_spec_id: spec_a,
                version: 1,
                dek: &dek,
                payload: &out.bytes,
                aad_or_tweak: Some(b"wrong-aad"),
                usage: CipherUsage::Direct,
                explicit_version: None,
                params: &params,
            })
            .is_err());

        // Missing AAD
        assert!(engine
            .decrypt(&CipherInput {
                namespace_id: ns_a,
                key_spec_id: spec_a,
                version: 1,
                dek: &dek,
                payload: &out.bytes,
                aad_or_tweak: None,
                usage: CipherUsage::Direct,
                explicit_version: None,
                params: &params,
            })
            .is_err());
    }
}

#[test]
fn usage_domain_separation_blocks_direct_vs_datakey() {
    let registry = CipherRegistry::new_default();
    let ns_id = Uuid::from_u128(11);
    let key_spec_id = Uuid::from_u128(12);
    let dek = sample_dek(0xAB);
    let params = AlgorithmParams::None;

    for alg in all_algorithms() {
        let engine = registry.get(alg).unwrap();
        for (enc_usage, dec_usage) in [
            (CipherUsage::Direct, CipherUsage::DataKey),
            (CipherUsage::DataKey, CipherUsage::Direct),
        ] {
            let out = engine
                .encrypt(&CipherInput {
                    namespace_id: ns_id,
                    key_spec_id,
                    version: 1,
                    dek: &dek,
                    payload: b"domain-separated",
                    aad_or_tweak: None,
                    usage: enc_usage,
                    explicit_version: None,
                    params: &params,
                })
                .unwrap();

            assert!(engine
                .decrypt(&CipherInput {
                    namespace_id: ns_id,
                    key_spec_id,
                    version: 1,
                    dek: &dek,
                    payload: &out.bytes,
                    aad_or_tweak: None,
                    usage: dec_usage,
                    explicit_version: None,
                    params: &params,
                })
                .is_err());

            // Also confirm tampering the header usage byte alone cannot bypass context binding.
            let mut forged = out.bytes.clone();
            forged[2] = dec_usage.as_u8();
            assert!(engine
                .decrypt(&CipherInput {
                    namespace_id: ns_id,
                    key_spec_id,
                    version: 1,
                    dek: &dek,
                    payload: &forged,
                    aad_or_tweak: None,
                    usage: dec_usage,
                    explicit_version: None,
                    params: &params,
                })
                .is_err());
        }
    }
}

#[test]
fn key_commitment_rejects_mismatched_commit_tag_before_decrypt() {
    let registry = CipherRegistry::new_default();
    let ns_id = Uuid::from_u128(50);
    let key_spec_id = Uuid::from_u128(51);
    let dek = sample_dek(0xCD);
    let params = AlgorithmParams::None;

    for alg in all_algorithms() {
        let engine = registry.get(alg).unwrap();
        let out = engine
            .encrypt(&CipherInput {
                namespace_id: ns_id,
                key_spec_id,
                version: 1,
                dek: &dek,
                payload: b"commit-bound-plaintext",
                aad_or_tweak: Some(b"ctx"),
                usage: CipherUsage::Direct,
                explicit_version: None,
                params: &params,
            })
            .unwrap();

        let parsed = decode_binary(&out.bytes).unwrap();
        let mut bad_tag = parsed.commit_tag;
        bad_tag[0] ^= 0x80;

        let tampered = encode_binary(
            parsed.algorithm,
            parsed.usage,
            parsed.key_version,
            parsed.salt,
            parsed.nonce,
            &bad_tag,
            parsed.ciphertext_and_tag,
        );

        let err = engine
            .decrypt(&CipherInput {
                namespace_id: ns_id,
                key_spec_id,
                version: 1,
                dek: &dek,
                payload: &tampered,
                aad_or_tweak: Some(b"ctx"),
                usage: CipherUsage::Direct,
                explicit_version: None,
                params: &params,
            })
            .expect_err("mismatched commit tag must fail");

        match err {
            CoreError::CryptoError(msg) => {
                assert!(
                    msg.to_lowercase().contains("commit"),
                    "expected commitment error before AEAD decrypt, got: {msg}"
                );
            }
            other => panic!("expected CryptoError for commitment mismatch, got: {other:?}"),
        }
    }
}

#[test]
fn explicit_key_version_mismatch_rejected() {
    let registry = CipherRegistry::new_default();
    let ns_id = Uuid::from_u128(60);
    let key_spec_id = Uuid::from_u128(61);
    let dek = sample_dek(0xEF);
    let params = AlgorithmParams::None;

    for alg in all_algorithms() {
        let engine = registry.get(alg).unwrap();
        let out = engine
            .encrypt(&CipherInput {
                namespace_id: ns_id,
                key_spec_id,
                version: 2,
                dek: &dek,
                payload: b"versioned-payload",
                aad_or_tweak: None,
                usage: CipherUsage::Direct,
                explicit_version: None,
                params: &params,
            })
            .unwrap();

        assert!(engine
            .decrypt(&CipherInput {
                namespace_id: ns_id,
                key_spec_id,
                version: 2,
                dek: &dek,
                payload: &out.bytes,
                aad_or_tweak: None,
                usage: CipherUsage::Direct,
                explicit_version: Some(1),
                params: &params,
            })
            .is_err());

        assert!(engine
            .decrypt(&CipherInput {
                namespace_id: ns_id,
                key_spec_id,
                version: 2,
                dek: &dek,
                payload: &out.bytes,
                aad_or_tweak: None,
                usage: CipherUsage::Direct,
                explicit_version: Some(2),
                params: &params,
            })
            .is_ok());
    }
}

#[test]
fn malformed_envelope_no_panic() {
    let engine = HkdfAes256GcmEngine;
    let valid = encode_binary(
        CipherAlgorithm::HkdfAes256Gcm,
        CipherUsage::Direct,
        1,
        &[0x11; 32],
        &[0x22; 12],
        &[0x33; 32],
        &[0x44; 24],
    );

    // Every truncated prefix must fail without panicking.
    for len in 0..(8 + 32 + 1 + 12 + 32) {
        assert!(decode_binary(&valid[..len]).is_err(), "len {len} must fail");
        assert!(
            engine.inspect_ciphertext(&valid[..len]).is_err(),
            "inspect len {len} must fail"
        );
    }

    // salt_len = 255
    let mut huge_salt = valid.clone();
    huge_salt[7] = 255;
    assert!(decode_binary(&huge_salt).is_err());
    assert!(engine.inspect_ciphertext(&huge_salt).is_err());

    // nonce_len = 255
    let mut huge_nonce = valid.clone();
    huge_nonce[8 + 32] = 255;
    assert!(decode_binary(&huge_nonce).is_err());
    assert!(engine.inspect_ciphertext(&huge_nonce).is_err());

    // format_version = 0x99
    let mut bad_ver = valid.clone();
    bad_ver[0] = 0x99;
    assert!(decode_binary(&bad_ver).is_err());

    // unknown alg_id = 0x77
    let mut bad_alg = valid.clone();
    bad_alg[1] = 0x77;
    assert!(decode_binary(&bad_alg).is_err());

    // unknown usage = 0x09
    let mut bad_usage = valid.clone();
    bad_usage[2] = 0x09;
    assert!(decode_binary(&bad_usage).is_err());

    // Wrong algorithm for engine inspect
    let siv_engine = Aes256GcmSivEngine;
    assert!(siv_engine.inspect_ciphertext(&valid).is_err());
    let xchacha_engine = XChaCha20Poly1305Engine;
    assert!(xchacha_engine.inspect_ciphertext(&valid).is_err());

    // Invalid REST prefix / base64url
    for bad in [
        "",
        "AAAA",
        "tc:v2:AAAA",
        "tc:v1:!!!invalid!!!",
        "tc:v1:AA==",
        "tc:v1:a+b/c",
        "tc:v1:A",
    ] {
        assert!(decode_rest(bad).is_err(), "REST input {bad:?} must fail");
    }

    assert_eq!(ENVELOPE_FORMAT_VERSION, 0x01);
}

#[test]
fn rest_encoding_prefix_and_roundtrip() {
    let raw = encode_binary(
        CipherAlgorithm::XChaCha20Poly1305,
        CipherUsage::DataKey,
        9,
        &[0xAA; 32],
        &[0xBB; 24],
        &[0xCC; 32],
        &[0xDD; 40],
    );
    let encoded = encode_rest(&raw);
    assert!(encoded.starts_with(REST_PREFIX));
    assert!(!encoded.contains('='));
    assert!(!encoded.contains('+'));
    assert!(!encoded.contains('/'));

    let decoded = decode_rest(&encoded).expect("valid REST ciphertext should decode");
    assert_eq!(decoded, raw);

    let parsed = decode_binary(&decoded).unwrap();
    assert_eq!(parsed.algorithm, CipherAlgorithm::XChaCha20Poly1305);
    assert_eq!(parsed.usage, CipherUsage::DataKey);
    assert_eq!(parsed.key_version, 9);
}

#[test]
fn shamir_seal_init_seal_unseal_lifecycle() {
    let seal = ShamirSeal::new_uninitialized();
    assert_eq!(seal.seal_type(), "shamir");
    assert_eq!(block_on(seal.state()), SealState::Uninitialized);
    assert!(seal.metadata().is_none());
    assert_eq!(block_on(seal.root_key()), Err(CoreError::Uninitialized));
    assert_eq!(
        block_on(seal.submit_unseal_share(SecretBytes::from_slice(&[1, 2]))),
        Err(CoreError::Uninitialized)
    );
    assert_eq!(block_on(seal.seal()), Err(CoreError::Uninitialized));
    assert_eq!(
        block_on(seal.reset_progress()),
        Err(CoreError::Uninitialized)
    );

    let init = block_on(seal.initialize(SealInitConfig {
        threshold: 3,
        shares: 5,
    }))
    .expect("initialize should succeed");
    assert_eq!(init.shares.len(), 5);
    assert_eq!(init.metadata.seal_type, "shamir");
    assert_eq!(init.metadata.threshold, 3);
    assert_eq!(init.metadata.shares, 5);
    assert_eq!(init.bootstrap_root_key.len(), 32);

    // Seal transitions to Sealed immediately and does NOT retain root_key in memory.
    assert_eq!(block_on(seal.state()), SealState::Sealed);
    assert_eq!(block_on(seal.root_key()), Err(CoreError::Sealed));
    assert_eq!(seal.metadata(), Some(init.metadata.clone()));

    // Double init rejected.
    assert_eq!(
        block_on(seal.initialize(SealInitConfig {
            threshold: 2,
            shares: 3,
        }))
        .unwrap_err(),
        CoreError::AlreadyInitialized
    );

    // Canary verifies against bootstrap_root_key and fails against wrong key.
    assert!(ShamirSeal::verify_canary(&init.bootstrap_root_key, &init.metadata).is_ok());
    let wrong_rk = SecretBytes::from_slice(&[0x00; 32]);
    assert_eq!(
        ShamirSeal::verify_canary(&wrong_rk, &init.metadata),
        Err(CoreError::CanaryMismatch)
    );

    // Submit shares 1, 2, 3 (from index 1, 3, 4 to verify non-contiguous subset).
    let p1 = block_on(seal.submit_unseal_share(init.shares[1].clone())).unwrap();
    assert_eq!(
        p1,
        vault_core::UnsealProgress {
            sealed: true,
            threshold: 3,
            progress: 1,
        }
    );
    assert_eq!(block_on(seal.root_key()), Err(CoreError::Sealed));

    let p2 = block_on(seal.submit_unseal_share(init.shares[3].clone())).unwrap();
    assert_eq!(p2.progress, 2);
    assert!(p2.sealed);

    let p3 = block_on(seal.submit_unseal_share(init.shares[4].clone())).unwrap();
    assert!(!p3.sealed);
    assert_eq!(p3.progress, 3);
    assert_eq!(block_on(seal.state()), SealState::Unsealed);
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);

    // Re-sealing wipes root_key.
    block_on(seal.seal()).unwrap();
    assert_eq!(block_on(seal.state()), SealState::Sealed);
    assert_eq!(block_on(seal.root_key()), Err(CoreError::Sealed));

    // Reloading persisted metadata on a fresh seal instance allows unsealing.
    let reloaded = ShamirSeal::new_sealed(init.metadata.clone());
    assert_eq!(block_on(reloaded.state()), SealState::Sealed);
    block_on(reloaded.submit_unseal_share(init.shares[0].clone())).unwrap();
    block_on(reloaded.submit_unseal_share(init.shares[2].clone())).unwrap();
    let final_p = block_on(reloaded.submit_unseal_share(init.shares[4].clone())).unwrap();
    assert!(!final_p.sealed);
    assert_eq!(
        block_on(reloaded.root_key()).unwrap(),
        init.bootstrap_root_key
    );

    // load_metadata works on an uninitialized seal and rejects if already loaded.
    let loaded = ShamirSeal::new_uninitialized();
    loaded.load_metadata(init.metadata.clone()).unwrap();
    assert_eq!(block_on(loaded.state()), SealState::Sealed);
    assert_eq!(
        loaded.load_metadata(init.metadata),
        Err(CoreError::AlreadyInitialized)
    );
}

#[test]
fn shamir_seal_duplicate_share_does_not_advance_progress() {
    let seal = ShamirSeal::new_uninitialized();
    let init = block_on(seal.initialize(SealInitConfig {
        threshold: 3,
        shares: 5,
    }))
    .unwrap();

    // Empty and zero-ID shares are rejected without advancing progress.
    assert_eq!(
        block_on(seal.submit_unseal_share(SecretBytes::new(vec![]))),
        Err(CoreError::InvalidShare)
    );
    assert_eq!(
        block_on(seal.submit_unseal_share(SecretBytes::from_slice(&[1]))),
        Err(CoreError::InvalidShare)
    );
    let mut zero_id = init.shares[0].as_bytes().to_vec();
    zero_id[0] = 0;
    assert_eq!(
        block_on(seal.submit_unseal_share(SecretBytes::new(zero_id))),
        Err(CoreError::InvalidShare)
    );

    let first = block_on(seal.submit_unseal_share(init.shares[0].clone())).unwrap();
    assert_eq!(first.progress, 1);
    assert!(first.sealed);

    // Submitting share 1 repeatedly must keep progress at 1.
    let dup = block_on(seal.submit_unseal_share(init.shares[0].clone())).unwrap();
    assert_eq!(dup.progress, 1);
    assert!(dup.sealed);

    let dup2 = block_on(seal.submit_unseal_share(init.shares[0].clone())).unwrap();
    assert_eq!(dup2.progress, 1);
    assert!(dup2.sealed);
    assert_eq!(block_on(seal.state()), SealState::Sealed);
}

#[test]
fn shamir_seal_corrupted_share_fails_canary_and_resets_progress() {
    let seal = ShamirSeal::new_uninitialized();
    let init = block_on(seal.initialize(SealInitConfig {
        threshold: 3,
        shares: 5,
    }))
    .unwrap();

    let p1 = block_on(seal.submit_unseal_share(init.shares[0].clone())).unwrap();
    assert_eq!(p1.progress, 1);
    let p2 = block_on(seal.submit_unseal_share(init.shares[1].clone())).unwrap();
    assert_eq!(p2.progress, 2);

    let mut corrupted = init.shares[2].as_bytes().to_vec();
    corrupted[5] ^= 0xFF;
    let err = block_on(seal.submit_unseal_share(SecretBytes::new(corrupted)));
    assert_eq!(err, Err(CoreError::CanaryMismatch));
    assert_eq!(block_on(seal.state()), SealState::Sealed);
    assert_eq!(block_on(seal.root_key()), Err(CoreError::Sealed));

    // Progress must have been reset to 0: resubmitting share 0 yields progress == 1.
    let after_reset = block_on(seal.submit_unseal_share(init.shares[0].clone())).unwrap();
    assert_eq!(after_reset.progress, 1);
    assert!(after_reset.sealed);

    // Completing with valid shares succeeds.
    assert_eq!(
        block_on(seal.submit_unseal_share(init.shares[1].clone()))
            .unwrap()
            .progress,
        2
    );
    let done = block_on(seal.submit_unseal_share(init.shares[2].clone())).unwrap();
    assert!(!done.sealed);
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);
}

#[test]
fn shamir_seal_rejects_wrong_length_first_share_without_wedging() {
    let seal = ShamirSeal::new_uninitialized();
    let init = block_on(seal.initialize(SealInitConfig {
        threshold: 3,
        shares: 5,
    }))
    .unwrap();

    // Malformed short share (2 bytes) as first share must be rejected, not stored.
    assert_eq!(
        block_on(seal.submit_unseal_share(SecretBytes::from_slice(&[1, 0xFF]))),
        Err(CoreError::InvalidShare)
    );
    // Over-length share (34 bytes) must also be rejected.
    let mut too_long = init.shares[0].as_bytes().to_vec();
    too_long.push(0xAA);
    assert_eq!(
        block_on(seal.submit_unseal_share(SecretBytes::new(too_long))),
        Err(CoreError::InvalidShare)
    );
    assert_eq!(block_on(seal.state()), SealState::Sealed);

    // Valid shares (including share 1) still advance from progress == 0 and unseal cleanly.
    let p1 = block_on(seal.submit_unseal_share(init.shares[0].clone())).unwrap();
    assert_eq!(p1.progress, 1);
    assert!(p1.sealed);
    let p2 = block_on(seal.submit_unseal_share(init.shares[1].clone())).unwrap();
    assert_eq!(p2.progress, 2);
    assert!(p2.sealed);
    let p3 = block_on(seal.submit_unseal_share(init.shares[2].clone())).unwrap();
    assert!(!p3.sealed);
    assert_eq!(p3.progress, 3);
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);
}

#[test]
fn shamir_seal_rejects_out_of_range_share_id() {
    let seal = ShamirSeal::new_uninitialized();
    let init = block_on(seal.initialize(SealInitConfig {
        threshold: 3,
        shares: 5,
    }))
    .unwrap();

    let mut out_of_range = init.shares[0].as_bytes().to_vec();
    out_of_range[0] = init.metadata.shares + 1;
    assert_eq!(
        block_on(seal.submit_unseal_share(SecretBytes::new(out_of_range))),
        Err(CoreError::InvalidShare)
    );
    assert_eq!(block_on(seal.state()), SealState::Sealed);

    // Progress remained 0: first valid share yields progress == 1.
    let p1 = block_on(seal.submit_unseal_share(init.shares[0].clone())).unwrap();
    assert_eq!(p1.progress, 1);
    assert!(p1.sealed);
}

#[test]
fn shamir_seal_uses_two_layer_sk_gen_and_rekeys_invalidating_old_shares() {
    let seal = ShamirSeal::new_uninitialized();
    let init = block_on(seal.initialize(SealInitConfig {
        threshold: 3,
        shares: 5,
    }))
    .unwrap();

    // New init uses generation 1 and wraps RK under SK_1.
    assert_eq!(init.metadata.generation, 1);
    assert!(init.metadata.wrapped_rk.is_some());
    assert!(init.metadata.wrapped_rk_nonce.is_some());
    assert_eq!(seal.progress(), 0);

    // Collect 1 partial share before prepare_rekey to ensure prepare_rekey does not mutate it.
    let p1 = block_on(seal.submit_unseal_share(init.shares[0].clone())).unwrap();
    assert_eq!(p1.progress, 1);
    assert_eq!(seal.progress(), 1);
    let meta_before = seal.metadata().unwrap();

    // prepare_rekey rejects wrong/insufficient shares and invalid configs without mutating state.
    assert!(block_on(seal.prepare_rekey(
        &init.shares[..2],
        SealInitConfig {
            threshold: 2,
            shares: 4,
        },
    ))
    .is_err());
    let mut bad_share = init.shares[2].as_bytes().to_vec();
    bad_share[4] ^= 0xFF;
    assert_eq!(
        block_on(seal.prepare_rekey(
            &[
                init.shares[0].clone(),
                init.shares[1].clone(),
                SecretBytes::new(bad_share),
            ],
            SealInitConfig {
                threshold: 2,
                shares: 4,
            },
        ))
        .unwrap_err(),
        CoreError::CanaryMismatch
    );
    assert_eq!(seal.metadata(), Some(meta_before.clone()));
    assert_eq!(seal.progress(), 1);

    // prepare_rekey succeeds and MUST NOT mutate in-memory metadata or progress until commit.
    let rekey = block_on(seal.prepare_rekey(
        &init.shares[..3],
        SealInitConfig {
            threshold: 2,
            shares: 4,
        },
    ))
    .unwrap();
    assert_eq!(rekey.metadata.generation, 2);
    assert_eq!(rekey.metadata.threshold, 2);
    assert_eq!(rekey.metadata.shares, 4);
    assert_eq!(rekey.shares.len(), 4);
    assert_eq!(rekey.bootstrap_root_key, init.bootstrap_root_key);
    assert!(rekey.metadata.wrapped_rk.is_some());
    assert!(rekey.metadata.wrapped_rk_nonce.is_some());

    // Still untouched before commit!
    assert_eq!(seal.metadata(), Some(meta_before));
    assert_eq!(seal.progress(), 1);

    // Old shares still unseal before commit.
    let p2 = block_on(seal.submit_unseal_share(init.shares[1].clone())).unwrap();
    assert_eq!(p2.progress, 2);
    let p3 = block_on(seal.submit_unseal_share(init.shares[2].clone())).unwrap();
    assert!(!p3.sealed);
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);

    // Commit while unsealed updates metadata without dropping root_key.
    block_on(seal.commit_rekey_metadata(rekey.metadata.clone())).unwrap();
    assert_eq!(seal.metadata(), Some(rekey.metadata.clone()));
    assert_eq!(block_on(seal.state()), SealState::Unsealed);
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);

    // Re-seal: old shares MUST fail (share ID 5 is out of range, shares 1..=2 fail unwrap/canary).
    block_on(seal.seal()).unwrap();
    assert_eq!(
        block_on(seal.submit_unseal_share(init.shares[4].clone())),
        Err(CoreError::InvalidShare)
    );
    assert_eq!(
        block_on(seal.submit_unseal_share(init.shares[0].clone()))
            .unwrap()
            .progress,
        1
    );
    assert_eq!(
        block_on(seal.submit_unseal_share(init.shares[1].clone())),
        Err(CoreError::CanaryMismatch)
    );
    assert_eq!(seal.progress(), 0);
    assert_eq!(block_on(seal.state()), SealState::Sealed);

    // New shares unseal cleanly to the EXACT same root key.
    assert_eq!(
        block_on(seal.submit_unseal_share(rekey.shares[1].clone()))
            .unwrap()
            .progress,
        1
    );
    let unsealed = block_on(seal.submit_unseal_share(rekey.shares[3].clone())).unwrap();
    assert!(!unsealed.sealed);
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);

    // Committing while Sealed clears pending shares.
    block_on(seal.seal()).unwrap();
    let rekey2 = block_on(seal.prepare_rekey(
        &rekey.shares[..2],
        SealInitConfig {
            threshold: 2,
            shares: 3,
        },
    ))
    .unwrap();
    assert_eq!(rekey2.metadata.generation, 3);
    assert_eq!(
        block_on(seal.submit_unseal_share(rekey.shares[0].clone()))
            .unwrap()
            .progress,
        1
    );
    block_on(seal.commit_rekey_metadata(rekey2.metadata.clone())).unwrap();
    assert_eq!(seal.progress(), 0);
    assert_eq!(seal.metadata(), Some(rekey2.metadata));
    block_on(seal.submit_unseal_share(rekey2.shares[0].clone())).unwrap();
    let unsealed2 = block_on(seal.submit_unseal_share(rekey2.shares[2].clone())).unwrap();
    assert!(!unsealed2.sealed);
    assert_eq!(block_on(seal.root_key()).unwrap(), init.bootstrap_root_key);
}

#[test]
fn shamir_seal_commit_rekey_metadata_validates_invariants() {
    let seal = ShamirSeal::new_uninitialized();
    let init = block_on(seal.initialize(SealInitConfig {
        threshold: 2,
        shares: 3,
    }))
    .unwrap();
    let valid_rekey = block_on(seal.prepare_rekey(
        &init.shares[..2],
        SealInitConfig {
            threshold: 2,
            shares: 4,
        },
    ))
    .unwrap();

    // Unseal first so we can verify canary enforcement while Unsealed.
    block_on(seal.submit_unseal_share(init.shares[0].clone())).unwrap();
    block_on(seal.submit_unseal_share(init.shares[1].clone())).unwrap();
    let gen1 = seal.metadata().unwrap();

    // Non-advancing generation (equal and lower) rejected.
    let mut same_gen = valid_rekey.metadata.clone();
    same_gen.generation = gen1.generation;
    assert!(matches!(
        block_on(seal.commit_rekey_metadata(same_gen)),
        Err(CoreError::InvalidInput(_))
    ));
    let mut zero_gen = valid_rekey.metadata.clone();
    zero_gen.generation = 0;
    assert!(matches!(
        block_on(seal.commit_rekey_metadata(zero_gen)),
        Err(CoreError::InvalidInput(_))
    ));

    // Invalid threshold (0 or > shares) rejected.
    let mut zero_thresh = valid_rekey.metadata.clone();
    zero_thresh.threshold = 0;
    assert!(matches!(
        block_on(seal.commit_rekey_metadata(zero_thresh)),
        Err(CoreError::InvalidInput(_))
    ));
    let mut too_high_thresh = valid_rekey.metadata.clone();
    too_high_thresh.threshold = too_high_thresh.shares + 1;
    assert!(matches!(
        block_on(seal.commit_rekey_metadata(too_high_thresh)),
        Err(CoreError::InvalidInput(_))
    ));

    // Missing wrapped_rk or wrapped_rk_nonce rejected.
    let mut no_wrapped_rk = valid_rekey.metadata.clone();
    no_wrapped_rk.wrapped_rk = None;
    assert!(matches!(
        block_on(seal.commit_rekey_metadata(no_wrapped_rk)),
        Err(CoreError::InvalidInput(_))
    ));
    let mut no_nonce = valid_rekey.metadata.clone();
    no_nonce.wrapped_rk_nonce = None;
    assert!(matches!(
        block_on(seal.commit_rekey_metadata(no_nonce)),
        Err(CoreError::InvalidInput(_))
    ));

    // Wrong canary while Unsealed rejected without mutating metadata.
    let mut bad_canary = valid_rekey.metadata.clone();
    bad_canary.canary_ciphertext[0] ^= 0xFF;
    assert!(matches!(
        block_on(seal.commit_rekey_metadata(bad_canary)),
        Err(CoreError::CanaryMismatch)
    ));
    assert_eq!(seal.metadata(), Some(gen1.clone()));

    // Sealed mode also rejects invalid metadata without clearing pending shares.
    block_on(seal.seal()).unwrap();
    assert_eq!(
        block_on(seal.submit_unseal_share(init.shares[0].clone()))
            .unwrap()
            .progress,
        1
    );
    let mut bad_sealed = valid_rekey.metadata.clone();
    bad_sealed.generation = gen1.generation;
    assert!(matches!(
        block_on(seal.commit_rekey_metadata(bad_sealed)),
        Err(CoreError::InvalidInput(_))
    ));
    assert_eq!(seal.metadata(), Some(gen1));
    assert_eq!(seal.progress(), 1);

    // Valid metadata commits cleanly and clears pending shares.
    block_on(seal.commit_rekey_metadata(valid_rekey.metadata.clone())).unwrap();
    assert_eq!(seal.metadata(), Some(valid_rekey.metadata));
    assert_eq!(seal.progress(), 0);
}

#[test]
fn shamir_seal_legacy_wrapped_rk_none_unseals_and_rekeys_to_gen2() {
    use aes_gcm::aead::{Aead, KeyInit};
    use aes_gcm::{Aes256Gcm, Nonce};
    use vault_core::SealMetadata;
    use vault_crypto::{kdf, shamir};

    let legacy_rk = SecretBytes::from_slice(&[0x5A; 32]);
    let legacy_shares = shamir::split_secret(&legacy_rk, 2, 3).unwrap();
    let canary_key = kdf::derive_seal_canary_key(&legacy_rk).unwrap();
    let cipher = Aes256Gcm::new_from_slice(canary_key.as_bytes()).unwrap();
    let nonce = [0x12u8; 12];
    let canary_ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), b"vault:v1:canary-ok".as_ref())
        .unwrap();

    // Deserialize legacy v0.1 JSON without generation / wrapped_rk / wrapped_rk_nonce.
    let legacy_json = serde_json::json!({
        "seal_type": "shamir",
        "threshold": 2,
        "shares": 3,
        "canary_ciphertext": canary_ciphertext,
        "canary_nonce": nonce.to_vec(),
        "created_at": "2026-12-20T00:00:00Z",
    });
    let legacy_meta: SealMetadata = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(legacy_meta.generation, 1);
    assert_eq!(legacy_meta.wrapped_rk, None);
    assert_eq!(legacy_meta.wrapped_rk_nonce, None);

    let seal = ShamirSeal::new_sealed(legacy_meta);
    block_on(seal.submit_unseal_share(legacy_shares[0].clone())).unwrap();
    let done = block_on(seal.submit_unseal_share(legacy_shares[2].clone())).unwrap();
    assert!(!done.sealed);
    assert_eq!(block_on(seal.root_key()).unwrap(), legacy_rk);

    // Rekeying from legacy metadata upgrades to generation 2 with wrapped_rk.
    let rekey = block_on(seal.prepare_rekey(
        &legacy_shares[..2],
        SealInitConfig {
            threshold: 2,
            shares: 4,
        },
    ))
    .unwrap();
    assert_eq!(rekey.metadata.generation, 2);
    assert!(rekey.metadata.wrapped_rk.is_some());
    assert!(rekey.metadata.wrapped_rk_nonce.is_some());
    assert_eq!(rekey.bootstrap_root_key, legacy_rk);

    block_on(seal.commit_rekey_metadata(rekey.metadata)).unwrap();
    block_on(seal.seal()).unwrap();
    block_on(seal.submit_unseal_share(legacy_shares[0].clone())).unwrap();
    assert_eq!(
        block_on(seal.submit_unseal_share(legacy_shares[1].clone())),
        Err(CoreError::CanaryMismatch)
    );
    block_on(seal.submit_unseal_share(rekey.shares[0].clone())).unwrap();
    let unsealed = block_on(seal.submit_unseal_share(rekey.shares[3].clone())).unwrap();
    assert!(!unsealed.sealed);
    assert_eq!(block_on(seal.root_key()).unwrap(), legacy_rk);
}

proptest! {
    #[test]
    fn proptest_roundtrip_all_engines(
        plaintext in prop::collection::vec(any::<u8>(), 0..=2048),
        aad in prop::option::of(prop::collection::vec(any::<u8>(), 0..=256)),
        dek_bytes in prop::array::uniform32(any::<u8>()),
        version in 1u32..=100,
    ) {
        let registry = CipherRegistry::new_default();
        let ns_id = Uuid::from_u128(0x1234_5678);
        let key_spec_id = Uuid::from_u128(0x9abc_def0);
        let dek = SecretBytes::from_slice(&dek_bytes);
        let params = AlgorithmParams::None;

        for alg in all_algorithms() {
            let engine = registry.get(alg).unwrap();
            let out = engine
                .encrypt(&CipherInput {
                    namespace_id: ns_id,
                    key_spec_id,
                    version,
                    dek: &dek,
                    payload: &plaintext,
                    aad_or_tweak: aad.as_deref(),
                    usage: CipherUsage::Direct,
                    explicit_version: None,
                    params: &params,
                })
                .unwrap();

            let recovered = engine
                .decrypt(&CipherInput {
                    namespace_id: ns_id,
                    key_spec_id,
                    version,
                    dek: &dek,
                    payload: &out.bytes,
                    aad_or_tweak: aad.as_deref(),
                    usage: CipherUsage::Direct,
                    explicit_version: Some(version),
                    params: &params,
                })
                .unwrap();

            prop_assert_eq!(recovered.as_bytes(), plaintext.as_slice());
        }
    }
}
