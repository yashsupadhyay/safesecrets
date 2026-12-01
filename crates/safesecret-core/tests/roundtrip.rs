use safesecret_core::{MasterKey, create_vault_header, decrypt_record, encrypt_record, verify_vault};

#[test]
fn generated_key_roundtrips_through_text_encoding() {
    let key = MasterKey::generate().unwrap();
    let encoded = key.expose_once().unwrap();
    let parsed = MasterKey::parse(&encoded).unwrap();

    let salt = [7_u8; 32];
    let vault_id = [9_u8; 16];
    let record = encrypt_record(&parsed, &salt, vault_id, b"secret-value").unwrap();
    let plaintext = decrypt_record(&parsed, &salt, &record).unwrap();
    assert_eq!(plaintext.as_slice(), b"secret-value");
}

#[test]
fn wrong_key_is_rejected() {
    let correct = MasterKey::generate().unwrap();
    let wrong = MasterKey::generate().unwrap();
    let salt = [7_u8; 32];
    let record = encrypt_record(&correct, &salt, [9_u8; 16], b"secret").unwrap();
    assert!(decrypt_record(&wrong, &salt, &record).is_err());
}

#[test]
fn tampering_is_rejected() {
    let key = MasterKey::generate().unwrap();
    let salt = [7_u8; 32];
    let mut record = encrypt_record(&key, &salt, [9_u8; 16], b"secret").unwrap();
    record.ciphertext[0] ^= 1;
    assert!(decrypt_record(&key, &salt, &record).is_err());
}

#[test]
fn vault_headers_are_randomized() {
    let key = MasterKey::generate().unwrap();

    let first = create_vault_header(&key).unwrap();
    let second = create_vault_header(&key).unwrap();

    assert_eq!(first.format, "safesecret");
    assert_eq!(first.version, 1);

    assert_ne!(first.vault_id, second.vault_id);
    assert_ne!(first.salt, second.salt);
}
