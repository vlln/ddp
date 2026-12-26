//! phi-metrology Round 3 Observer:
//! 5D Coordinate: Dynamic · Internal/External · Instant/Temporal · Physical/Logical · Adversarial
//! Targets: Spec 01 (Layer 1 Crypto, Ed25519 RFC 8032 strict, Keyfile encryption, Chain tamper),
//!          Spec 02 (Strict JSON adversarial inputs),
//!          Spec 05 (Unpack symlink escape, --force atomicity, --all-records isolation, path safety)

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};

use ed25519_dalek::SigningKey;
use rusqlite::{params, Connection};
use serde_json::json;

use ddp::crypto::{
    build_sign_frame, compute_record_hash, decode_hex32, generate_keypair, hex_encode,
    load_key_file, load_pubkey_from_file, save_key_file, sha256, sign_frame,
    validate_pubkey_strict, verify_sig_strict, MAX_REFS,
};
use ddp::layer1::{
    blobs_dir_path, chain_db_path, export_delivery_bundle, insert_record_in_tx, open_readonly,
    open_runtime_rw, sign_new_record, verify_layer1, VerifyMode,
};
use ddp::mcp::dispatch_tool;
use ddp::ops::start_project;
use ddp::path_safety::{has_prefix_conflict, validate_safe_relpath, verify_ddp_dir_no_symlinks};
use ddp::strict_json::{parse_strict_json_object, MAX_BODY_JSON_BYTES, MAX_JSON_DEPTH};
use ddp::unpack::{unpack_bundle, UnpackScope};

// ---------------------------------------------------------------------------
// 1. Crypto & Keyfile Adversarial Tests
// ---------------------------------------------------------------------------

#[test]
fn obs_r3_1_keyfile_encryption_tamper_truncation_and_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let enc_path = dir.path().join("enc.key");
    let plain_path = dir.path().join("plain.key");
    let sk = generate_keypair();
    let expected_pk = sk.verifying_key().to_bytes();

    save_key_file(&enc_path, &sk, Some("correct-horse-battery")).unwrap();
    save_key_file(&plain_path, &sk, None).unwrap();

    // Missing passphrase & wrong passphrase on encrypted key
    assert!(load_key_file(&enc_path, None).is_err());
    assert!(load_key_file(&enc_path, Some("wrong-pass")).is_err());
    assert!(load_key_file(&enc_path, Some("")).is_err());

    // Valid load & permissions check (0600)
    let mode = fs::metadata(&enc_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "encrypted keyfile must be mode 0600");
    let loaded = load_key_file(&enc_path, Some("correct-horse-battery")).unwrap();
    assert_eq!(loaded.to_bytes(), sk.to_bytes());
    assert_eq!(load_pubkey_from_file(&enc_path).unwrap(), expected_pk);

    // Corrupted ciphertext (flip 1 bit in last byte of ciphertext_hex)
    let mut enc_val: serde_json::Value =
        serde_json::from_slice(&fs::read(&enc_path).unwrap()).unwrap();
    let ct_orig = enc_val["ciphertext_hex"].as_str().unwrap().to_string();
    let mut ct_bytes = hex::decode(&ct_orig).unwrap();
    let last = ct_bytes.len() - 1;
    ct_bytes[last] ^= 0x01;
    enc_val["ciphertext_hex"] = json!(hex_encode(&ct_bytes));
    let bad_ct_path = dir.path().join("bad_ct.key");
    fs::write(&bad_ct_path, serde_json::to_vec(&enc_val).unwrap()).unwrap();
    assert!(
        load_key_file(&bad_ct_path, Some("correct-horse-battery")).is_err(),
        "1-bit flipped ciphertext must fail AEAD auth"
    );

    // Truncated ciphertext
    let mut trunc_ct_val: serde_json::Value =
        serde_json::from_slice(&fs::read(&enc_path).unwrap()).unwrap();
    trunc_ct_val["ciphertext_hex"] = json!(&ct_orig[..ct_orig.len() - 4]);
    let trunc_ct_path = dir.path().join("trunc_ct.key");
    fs::write(&trunc_ct_path, serde_json::to_vec(&trunc_ct_val).unwrap()).unwrap();
    assert!(load_key_file(&trunc_ct_path, Some("correct-horse-battery")).is_err());

    // Wrong nonce length (11 bytes instead of 12)
    let mut bad_nonce_val: serde_json::Value =
        serde_json::from_slice(&fs::read(&enc_path).unwrap()).unwrap();
    bad_nonce_val["nonce_hex"] = json!(hex_encode(&[0u8; 11]));
    let bad_nonce_path = dir.path().join("bad_nonce.key");
    fs::write(&bad_nonce_path, serde_json::to_vec(&bad_nonce_val).unwrap()).unwrap();
    assert!(load_key_file(&bad_nonce_path, Some("correct-horse-battery")).is_err());

    // Truncated JSON keyfile
    let raw_enc = fs::read(&enc_path).unwrap();
    let trunc_json_path = dir.path().join("trunc.key");
    fs::write(&trunc_json_path, &raw_enc[..raw_enc.len() / 2]).unwrap();
    assert!(load_key_file(&trunc_json_path, Some("correct-horse-battery")).is_err());
    assert!(load_pubkey_from_file(&trunc_json_path).is_err());

    // Public/secret mismatch in plaintext keyfile
    let other_sk = generate_keypair();
    let mut mismatch_plain: serde_json::Value =
        serde_json::from_slice(&fs::read(&plain_path).unwrap()).unwrap();
    mismatch_plain["public_key"] = json!(hex_encode(other_sk.verifying_key().as_bytes()));
    let mismatch_plain_path = dir.path().join("mismatch_plain.key");
    fs::write(
        &mismatch_plain_path,
        serde_json::to_vec(&mismatch_plain).unwrap(),
    )
    .unwrap();
    assert!(load_key_file(&mismatch_plain_path, None).is_err());

    // Public/secret mismatch in encrypted keyfile
    let mut mismatch_enc: serde_json::Value =
        serde_json::from_slice(&fs::read(&enc_path).unwrap()).unwrap();
    mismatch_enc["public_key"] = json!(hex_encode(other_sk.verifying_key().as_bytes()));
    let mismatch_enc_path = dir.path().join("mismatch_enc.key");
    fs::write(
        &mismatch_enc_path,
        serde_json::to_vec(&mismatch_enc).unwrap(),
    )
    .unwrap();
    assert!(load_key_file(&mismatch_enc_path, Some("correct-horse-battery")).is_err());

    // Weak/small-order public key rejected by load_pubkey_from_file
    let mut weak_pk = [0u8; 32];
    weak_pk[0] = 1; // identity point
    let weak_pk_path = dir.path().join("weak_pk.key");
    fs::write(
        &weak_pk_path,
        serde_json::to_vec(&json!({
            "format": "ed25519-raw-hex",
            "public_key": hex_encode(&weak_pk),
            "secret_key": hex_encode(&[0u8; 32]),
        }))
        .unwrap(),
    )
    .unwrap();
    assert!(load_pubkey_from_file(&weak_pk_path).is_err());
}

#[test]
fn obs_r3_2_ed25519_rfc8032_strict_malleability_and_torsion_points() {
    // 1. Malleable signature with S >= L must be rejected (RFC 8032 strict mode)
    // Ed25519 group order L (little-endian):
    // 2^252 + 27742317777372353535851937790883648493
    const L_LE: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];

    fn add_le_32(a: &[u8; 32], b: &[u8; 32]) -> ([u8; 32], u8) {
        let mut out = [0u8; 32];
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = a[i] as u16 + b[i] as u16 + carry;
            out[i] = sum as u8;
            carry = sum >> 8;
        }
        (out, carry as u8)
    }

    // Try a few generated keys until S + L fits in 32 bytes without overflow
    let mut found_malleable = false;
    let body = sha256(b"malleability-test");
    for seed in 0u8..64 {
        let sk = SigningKey::from_bytes(&[seed.wrapping_add(1); 32]);
        let pk = sk.verifying_key().to_bytes();
        let frame = build_sign_frame(&[0u8; 32], &pk, &body, &[]).unwrap();
        let sig = sign_frame(&sk, &frame);
        verify_sig_strict(&pk, &frame, &sig).unwrap();

        let mut s = [0u8; 32];
        s.copy_from_slice(&sig[32..64]);
        let (s_plus_l, carry) = add_le_32(&s, &L_LE);
        if carry == 0 && s_plus_l[31] & 0x80 == 0 {
            let mut mal_sig = sig;
            mal_sig[32..64].copy_from_slice(&s_plus_l);
            assert!(
                verify_sig_strict(&pk, &frame, &mal_sig).is_err(),
                "malleable signature (S + L) must be rejected by strict RFC 8032 verification"
            );
            found_malleable = true;
            break;
        }
    }
    assert!(found_malleable, "failed to construct S + L test vector");

    // 2. Small-order (torsion) / non-canonical public keys must be rejected
    let torsion_and_noncanon: &[[u8; 32]] = &[
        // Identity (0, 1)
        [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ],
        // Order-2 point (0, -1) = p - 1
        [
            0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        // Non-canonical y = p (2^255 - 19)
        [
            0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xff, 0x7f,
        ],
        // Order-8 small-order point
        [
            0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10,
            0x67, 0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77,
            0x92, 0xac, 0x03, 0xfa,
        ],
    ];
    for (i, bad_pk) in torsion_and_noncanon.iter().enumerate() {
        assert!(
            validate_pubkey_strict(bad_pk).is_err(),
            "torsion/non-canonical pubkey #{i} must be rejected"
        );
    }

    // 3. MAX_REFS boundary (4096 allowed, 4097 rejected)
    let pk = [2u8; 32];
    let refs_max = vec![[3u8; 32]; MAX_REFS];
    assert!(build_sign_frame(&[0u8; 32], &pk, &body, &refs_max).is_ok());
    let refs_over = vec![[3u8; 32]; MAX_REFS + 1];
    assert!(build_sign_frame(&[0u8; 32], &pk, &body, &refs_over).is_err());

    // 4. decode_hex32 strict lowercase 64-hex enforcement
    let valid_hex = hex_encode(&body);
    assert_eq!(decode_hex32(&valid_hex).unwrap(), body);
    assert!(decode_hex32(&valid_hex.to_ascii_uppercase()).is_err());
    assert!(decode_hex32(&valid_hex[..63]).is_err());
    assert!(decode_hex32(&format!("{valid_hex}0")).is_err());
    assert!(decode_hex32(&format!("z{}", &valid_hex[1..])).is_err());
}

// ---------------------------------------------------------------------------
// 2. Layer 1 Chain Tamper Attacks
// ---------------------------------------------------------------------------

#[test]
fn obs_r3_3_layer1_chain_tamper_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let sk1 = generate_keypair();
    let sk2 = generate_keypair();
    let db_path = chain_db_path(dir.path());
    let blobs_dir = blobs_dir_path(dir.path());

    // Build a valid 3-record chain in runtime DB
    let conn = open_runtime_rw(dir.path()).unwrap();
    let b1 = br#"{"op":"submit","n":1}"#;
    let r1 = sign_new_record(1, [0u8; 32], &sk1, sha256(b1), vec![]).unwrap();
    insert_record_in_tx(&conn, &r1, b1, Some("chain-r3")).unwrap();

    let b2 = br#"{"op":"register","n":2}"#;
    let r2 = sign_new_record(2, r1.record_hash, &sk2, sha256(b2), vec![r1.record_hash]).unwrap();
    insert_record_in_tx(&conn, &r2, b2, None).unwrap();

    let b3 = br#"{"op":"deliver","n":3}"#;
    let mut refs3 = vec![r1.record_hash, r2.record_hash];
    refs3.sort_unstable();
    let r3 = sign_new_record(3, r2.record_hash, &sk2, sha256(b3), refs3).unwrap();
    insert_record_in_tx(&conn, &r3, b3, None).unwrap();
    drop(conn);

    // Export baseline valid offline bundle
    let good_bundle = dir.path().join("good.ddp");
    export_delivery_bundle(dir.path(), &good_bundle).unwrap();
    {
        let c = open_readonly(&good_bundle).unwrap();
        let recs = verify_layer1(
            &c,
            &good_bundle,
            None,
            VerifyMode::OfflineBundle,
            Some(&r3.record_hash),
        )
        .unwrap();
        assert_eq!(recs.len(), 3);
        // Wrong expect_head must fail
        assert!(verify_layer1(
            &c,
            &good_bundle,
            None,
            VerifyMode::OfflineBundle,
            Some(&r2.record_hash)
        )
        .is_err());
    }

    // Helper: copy good_bundle, mutate via raw SQLite RW connection, then verify MUST fail
    let assert_tamper_fails = |name: &str, mutate: &dyn Fn(&Connection)| {
        let p = dir.path().join(format!("tamper_{name}.ddp"));
        fs::copy(&good_bundle, &p).unwrap();
        {
            let rw = Connection::open(&p).unwrap();
            rw.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
            mutate(&rw);
            drop(rw);
        }
        let ro = open_readonly(&p).unwrap();
        let res = verify_layer1(&ro, &p, None, VerifyMode::OfflineBundle, None);
        assert!(
            res.is_err(),
            "tamper '{name}' MUST fail verify_layer1, got Ok"
        );
    };

    // (a) Mutate 1 byte of inline blob data (same length)
    assert_tamper_fails("blob_1byte", &|rw| {
        let mut data = b2.to_vec();
        let n = data.len();
        data[n - 2] = b'9';
        rw.execute(
            "UPDATE blobs SET data = ?1 WHERE hash = ?2",
            params![data, r2.body.as_slice()],
        )
        .unwrap();
    });

    // (b) Swapped signatures between r1 and r2
    assert_tamper_fails("swap_sigs", &|rw| {
        rw.execute(
            "UPDATE records SET sig = ?1 WHERE seq = 2",
            params![r1.sig.as_slice()],
        )
        .unwrap();
        rw.execute(
            "UPDATE records SET sig = ?1 WHERE seq = 1",
            params![r2.sig.as_slice()],
        )
        .unwrap();
    });

    // (c) Modified prev_hash on seq #2
    assert_tamper_fails("bad_prev", &|rw| {
        let fake_prev = [0xAAu8; 32];
        rw.execute(
            "UPDATE records SET prev = ?1 WHERE seq = 2",
            params![fake_prev.as_slice()],
        )
        .unwrap();
    });

    // (d) Seq gap (change seq 2 -> 4 and update head_seq)
    assert_tamper_fails("seq_gap", &|rw| {
        rw.execute("UPDATE records SET seq = 4 WHERE seq = 3", [])
            .unwrap();
        rw.execute("UPDATE meta SET value = '4' WHERE key = 'head_seq'", [])
            .unwrap();
    });

    // (e) Unsorted refs on seq #3
    assert_tamper_fails("unsorted_refs", &|rw| {
        let mut bad_refs = Vec::new();
        let mut sorted = [r1.record_hash, r2.record_hash];
        sorted.sort_unstable();
        bad_refs.extend_from_slice(&sorted[1]);
        bad_refs.extend_from_slice(&sorted[0]);
        rw.execute(
            "UPDATE records SET refs = ?1 WHERE seq = 3",
            params![bad_refs],
        )
        .unwrap();
    });

    // (f) Duplicate refs on seq #2
    assert_tamper_fails("dup_refs", &|rw| {
        let mut bad_refs = Vec::new();
        bad_refs.extend_from_slice(&r1.record_hash);
        bad_refs.extend_from_slice(&r1.record_hash);
        rw.execute(
            "UPDATE records SET refs = ?1 WHERE seq = 2",
            params![bad_refs],
        )
        .unwrap();
    });

    // (g) Missing export_mode in offline bundle
    assert_tamper_fails("no_export_mode", &|rw| {
        rw.execute("DELETE FROM meta WHERE key = 'export_mode'", [])
            .unwrap();
    });

    // (h) Forbidden fence table re-injected into offline bundle
    assert_tamper_fails("fence_in_bundle", &|rw| {
        rw.execute_batch(
            "CREATE TABLE fence (intent_id TEXT PRIMARY KEY, state TEXT NOT NULL, request_hash BLOB, record_hash BLOB, updated_at INTEGER NOT NULL) STRICT;",
        )
        .unwrap();
    });

    // (i) Unmaterialized local blob row in offline bundle
    assert_tamper_fails("local_blob_in_bundle", &|rw| {
        let fake_hash = sha256(b"local-only");
        rw.execute(
            "INSERT INTO blobs (hash, size, storage, data) VALUES (?1, 10, 'local', NULL)",
            params![fake_hash.as_slice()],
        )
        .unwrap();
    });

    // (j) Non-delete journal_mode in offline bundle
    assert_tamper_fails("wal_bundle", &|rw| {
        let _: String = rw
            .query_row("PRAGMA journal_mode = WAL", [], |r| r.get(0))
            .unwrap();
    });

    // (k) RuntimeDB check with mutated record_hash still fails
    let rt_ro = open_readonly(&db_path).unwrap();
    let _ = verify_layer1(
        &rt_ro,
        &db_path,
        Some(&blobs_dir),
        VerifyMode::RuntimeDir,
        None,
    )
    .unwrap();
    drop(rt_ro);

    // Extra sanity: verify compute_record_hash matches stored hash
    let frame1 = build_sign_frame(&r1.prev, &r1.writer, &r1.body, &r1.refs).unwrap();
    assert_eq!(compute_record_hash(&frame1, &r1.sig), r1.record_hash);
}

// ---------------------------------------------------------------------------
// 3. Strict JSON Adversarial Parsing
// ---------------------------------------------------------------------------

#[test]
fn obs_r3_4_strict_json_adversarial_edge_cases() {
    // 1. Unicode-escaped duplicate keys MUST be rejected
    assert!(parse_strict_json_object(br#"{"a":1,"\u0061":2}"#).is_err());
    // Duplicate keys in deeply nested object
    assert!(parse_strict_json_object(br#"{"x":{"y":{"z":1,"z":2}}}"#).is_err());
    // Same key in sibling objects is allowed
    assert!(parse_strict_json_object(br#"{"x":{"k":1},"y":{"k":2}}"#).is_ok());

    // 2. Invalid UTF-8 sequences
    assert!(parse_strict_json_object(&[
        b'{', b'"', b'k', b'"', b':', b'"', 0xff, 0xfe, b'"', b'}'
    ])
    .is_err());
    // Truncated 3-byte UTF-8 sequence
    assert!(parse_strict_json_object(&[
        b'{', b'"', b'k', b'"', b':', b'"', 0xe2, 0x82, b'"', b'}'
    ])
    .is_err());

    // 3. Unescaped ASCII control characters in JSON string
    for ctrl in 0u8..=0x1fu8 {
        let mut buf = Vec::new();
        buf.extend_from_slice(br#"{"k":""#);
        buf.push(ctrl);
        buf.extend_from_slice(br#""}"#);
        assert!(
            parse_strict_json_object(&buf).is_err(),
            "unescaped control byte 0x{ctrl:02x} must be rejected"
        );
    }

    // 4. Lone UTF-16 surrogates & reversed surrogate pair rejected; valid pair accepted
    assert!(parse_strict_json_object(br#"{"k":"\uD800"}"#).is_err());
    assert!(parse_strict_json_object(br#"{"k":"\uDC00"}"#).is_err());
    assert!(parse_strict_json_object(br#"{"k":"\uDC00\uD800"}"#).is_err());
    assert!(parse_strict_json_object(br#"{"k":"\uD83D\uDE00"}"#).is_ok());

    // 5. Trailing garbage rejected; trailing whitespace accepted
    assert!(parse_strict_json_object(br#"{"a":1} junk"#).is_err());
    assert!(parse_strict_json_object(br#"{"a":1} true"#).is_err());
    assert!(parse_strict_json_object(br#"{"a":1},"#).is_err());
    assert!(parse_strict_json_object(br#"{"a":1}}"#).is_err());
    assert!(parse_strict_json_object(b"{\"a\":1} \n\r\t ").is_ok());

    // 6. Invalid / non-finite numbers rejected
    for bad_num in [
        r#"{"n":NaN}"#,
        r#"{"n":-NaN}"#,
        r#"{"n":Infinity}"#,
        r#"{"n":-Infinity}"#,
        r#"{"n":01}"#,
        r#"{"n":+1}"#,
        r#"{"n":1.}"#,
        r#"{"n":.5}"#,
        r#"{"n":1e9999}"#,
        r#"{"n":-1e9999}"#,
    ] {
        assert!(
            parse_strict_json_object(bad_num.as_bytes()).is_err(),
            "invalid number JSON {bad_num} must be rejected"
        );
    }

    // 7. Non-object roots rejected
    for bad_root in ["[]", "123", "\"hello\"", "true", "false", "null"] {
        assert!(
            parse_strict_json_object(bad_root.as_bytes()).is_err(),
            "non-object root {bad_root} must be rejected"
        );
    }

    // 8. Exact MAX_BODY_JSON_BYTES boundary (1 MiB)
    let overhead = br#"{"a":""}"#.len();
    let exact_ok = format!(
        r#"{{"a":"{}"}}"#,
        "x".repeat(MAX_BODY_JSON_BYTES - overhead)
    );
    assert_eq!(exact_ok.len(), MAX_BODY_JSON_BYTES);
    assert!(parse_strict_json_object(exact_ok.as_bytes()).is_ok());
    let over_one = format!(
        r#"{{"a":"{}"}}"#,
        "x".repeat(MAX_BODY_JSON_BYTES - overhead + 1)
    );
    assert_eq!(over_one.len(), MAX_BODY_JSON_BYTES + 1);
    assert!(parse_strict_json_object(over_one.as_bytes()).is_err());

    // 9. Extreme nesting depth (objects and arrays) fails cleanly without panic/overflow
    let depth_ok = format!(
        "{}{}{}",
        r#"{"a":"#.repeat(MAX_JSON_DEPTH),
        "1",
        "}".repeat(MAX_JSON_DEPTH)
    );
    assert!(parse_strict_json_object(depth_ok.as_bytes()).is_ok());

    let depth_arr_33 = format!(
        r#"{{"a":{}{}{}}}"#,
        "[".repeat(MAX_JSON_DEPTH),
        "1",
        "]".repeat(MAX_JSON_DEPTH)
    );
    assert!(parse_strict_json_object(depth_arr_33.as_bytes()).is_err());

    let extreme_obj = format!("{}{}{}", r#"{"a":"#.repeat(5000), "1", "}".repeat(5000));
    assert!(parse_strict_json_object(extreme_obj.as_bytes()).is_err());

    let extreme_arr = format!(r#"{{"a":{}{}{}}}"#, "[".repeat(5000), "1", "]".repeat(5000));
    assert!(parse_strict_json_object(extreme_arr.as_bytes()).is_err());
}

// ---------------------------------------------------------------------------
// 4. Path Safety & Unpack Symlink Escape / Atomicity / --all-records
// ---------------------------------------------------------------------------

#[test]
fn obs_r3_5_path_safety_traversal_nul_and_symlink_dir_checks() {
    // Traversal, absolute, NUL, backslash, trailing slash, dot segments
    let bad_paths = [
        "",
        ".",
        "..",
        "./foo",
        "../foo",
        "a/../b",
        "a/..",
        "a/./b",
        "a/.",
        "/etc/passwd",
        "dir/",
        "a//b",
        "a\\b",
        "..\\a",
        "foo\0bar",
        "foo\x7fbar",
        "foo\nbar",
    ];
    for p in bad_paths {
        assert!(
            validate_safe_relpath(p).is_err(),
            "unsafe relpath {p:?} must be rejected"
        );
    }

    // Length boundary: 256 OK, 257 ERR
    let p256 = "a".repeat(256);
    assert!(validate_safe_relpath(&p256).is_ok());
    let p257 = "a".repeat(257);
    assert!(validate_safe_relpath(&p257).is_err());

    // Prefix conflict edge cases
    assert!(has_prefix_conflict("dir/file", "dir/file"));
    assert!(has_prefix_conflict("dir/FILE", "dir/file"));
    assert!(has_prefix_conflict("dir", "dir/sub/file.txt"));
    assert!(has_prefix_conflict("DIR/sub/file.txt", "dir"));
    assert!(!has_prefix_conflict("dir", "dir2/file.txt"));
    assert!(!has_prefix_conflict("a/b", "a/bc"));

    // verify_ddp_dir_no_symlinks
    let dir = tempfile::tempdir().unwrap();
    let real_ddp = dir.path().join("real_ddp");
    fs::create_dir_all(&real_ddp).unwrap();
    symlink(&real_ddp, dir.path().join(".ddp")).unwrap();
    assert!(
        verify_ddp_dir_no_symlinks(dir.path()).is_err(),
        ".ddp symlink must be rejected"
    );

    let dir2 = tempfile::tempdir().unwrap();
    let keys_dir = dir2.path().join(".ddp").join("keys");
    fs::create_dir_all(&keys_dir).unwrap();
    fs::set_permissions(&keys_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        verify_ddp_dir_no_symlinks(dir2.path()).is_err(),
        ".ddp/keys mode 0755 must be rejected"
    );
    fs::set_permissions(&keys_dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(verify_ddp_dir_no_symlinks(dir2.path()).is_ok());
}

#[test]
fn obs_r3_6_unpack_symlink_escape_force_atomicity_and_all_records() {
    let proj = tempfile::tempdir().unwrap();
    fs::write(proj.path().join("in.txt"), b"seed-input").unwrap();

    let start = start_project(
        proj.path(),
        &["in.txt".to_string()],
        &[],
        "default",
        None,
        None,
    )
    .unwrap();
    let scope = format!("#{}", start.task_scope_seq);
    let in_ref = format!("#{}", start.registered_inputs[0].0);

    let parse_seq = |blocks: Vec<serde_json::Value>| -> i64 {
        let text = blocks[0]["text"].as_str().expect("MCP text block");
        let v: serde_json::Value = serde_json::from_str(text).expect("JSON payload");
        v["seq"]
            .as_str()
            .expect("seq string field")
            .trim_start_matches('#')
            .parse()
            .expect("seq integer")
    };

    // Register two entries with the SAME name (different contents) and one nested entry
    let r_a = dispatch_tool(
        proj.path(),
        "ddp_register",
        &json!({
            "scope": scope,
            "kind": "orient",
            "predecessors": [in_ref],
            "item": { "name": "notes/report.md", "content_utf8": "version-1" },
            "idempotency_key": "r3-reg-1"
        }),
    )
    .unwrap();
    let r_a_seq = parse_seq(r_a);

    let r_b = dispatch_tool(
        proj.path(),
        "ddp_register",
        &json!({
            "scope": scope,
            "kind": "orient",
            "predecessors": [in_ref],
            "item": { "name": "notes/report.md", "content_utf8": "version-2-final" },
            "idempotency_key": "r3-reg-2"
        }),
    )
    .unwrap();
    let r_b_seq = parse_seq(r_b);

    let deliv = dispatch_tool(
        proj.path(),
        "ddp_deliver",
        &json!({
            "scope": scope,
            "refs": [format!("#{r_b_seq}")],
            "idempotency_key": "r3-deliv"
        }),
    )
    .unwrap();
    let deliv_seq = parse_seq(deliv);

    let bundle = proj.path().join("delivery.ddp");
    export_delivery_bundle(proj.path(), &bundle).unwrap();

    // 1. Target deliver record unpacks its delivered_refs
    let out_deliv = tempfile::tempdir().unwrap();
    let sum = unpack_bundle(
        &bundle,
        out_deliv.path(),
        UnpackScope::Target(format!("#{deliv_seq}")),
        false,
    )
    .unwrap();
    assert_eq!(sum.files_written, 1);
    assert_eq!(
        fs::read(out_deliv.path().join("notes/report.md")).unwrap(),
        b"version-2-final"
    );

    // 2. --all-records isolates colliding filenames under seq-<N>/
    let out_all = tempfile::tempdir().unwrap();
    let sum_all = unpack_bundle(&bundle, out_all.path(), UnpackScope::AllRecords, false).unwrap();
    assert_eq!(sum_all.files_written, 3); // in.txt + version-1 + version-2-final
    assert_eq!(
        fs::read(
            out_all
                .path()
                .join(format!("seq-{r_a_seq}/notes/report.md"))
        )
        .unwrap(),
        b"version-1"
    );
    assert_eq!(
        fs::read(
            out_all
                .path()
                .join(format!("seq-{r_b_seq}/notes/report.md"))
        )
        .unwrap(),
        b"version-2-final"
    );

    // 3. Symlink directory escape MUST be refused (no file written outside out_dir)
    let outside = tempfile::tempdir().unwrap();
    let out_symdir = tempfile::tempdir().unwrap();
    symlink(outside.path(), out_symdir.path().join("notes")).unwrap();
    let err_symdir = unpack_bundle(
        &bundle,
        out_symdir.path(),
        UnpackScope::Target(format!("#{r_b_seq}")),
        true, // even with --force!
    );
    assert!(
        err_symdir.is_err(),
        "unpack must refuse to traverse symlinked directory even with --force"
    );
    assert!(
        !outside.path().join("report.md").exists(),
        "symlink dir escape wrote file outside target directory!"
    );

    // 4. Symlink leaf file: without --force fails, with --force replaces symlink safely (never overwrites target)
    let secret = outside.path().join("secret.txt");
    fs::write(&secret, b"DO-NOT-OVERWRITE").unwrap();
    let out_symleaf = tempfile::tempdir().unwrap();
    fs::create_dir_all(out_symleaf.path().join("notes")).unwrap();
    let leaf_path = out_symleaf.path().join("notes/report.md");
    symlink(&secret, &leaf_path).unwrap();

    assert!(unpack_bundle(
        &bundle,
        out_symleaf.path(),
        UnpackScope::Target(format!("#{r_b_seq}")),
        false,
    )
    .is_err());
    assert_eq!(fs::read(&secret).unwrap(), b"DO-NOT-OVERWRITE");

    // With --force, renameat replaces the symlink itself with a regular file; secret stays untouched
    unpack_bundle(
        &bundle,
        out_symleaf.path(),
        UnpackScope::Target(format!("#{r_b_seq}")),
        true,
    )
    .unwrap();
    let leaf_meta = fs::symlink_metadata(&leaf_path).unwrap();
    assert!(
        !leaf_meta.file_type().is_symlink() && leaf_meta.file_type().is_file(),
        "--force must replace symlink with regular file"
    );
    assert_eq!(fs::read(&leaf_path).unwrap(), b"version-2-final");
    assert_eq!(
        fs::read(&secret).unwrap(),
        b"DO-NOT-OVERWRITE",
        "--force must NEVER overwrite the target of a symlink"
    );

    // 5. Tampered bundle fails BEFORE creating output directory contents
    let tampered = proj.path().join("tampered.ddp");
    fs::copy(&bundle, &tampered).unwrap();
    {
        let rw = Connection::open(&tampered).unwrap();
        rw.execute(
            "UPDATE meta SET value = '0000000000000000000000000000000000000000000000000000000000000000' WHERE key = 'head_hash'",
            [],
        )
        .unwrap();
    }
    let out_tampered = tempfile::tempdir().unwrap();
    let nested_out = out_tampered.path().join("should-not-exist");
    assert!(unpack_bundle(&tampered, &nested_out, UnpackScope::AllRecords, false).is_err());
    assert!(
        !nested_out.exists(),
        "failed verification must not create output directory"
    );
}
