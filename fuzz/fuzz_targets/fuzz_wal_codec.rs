#![no_main]
use kvox_storage::codec::{decode_record, decode_record_with_crypto, inspect_wal_frame};
use kvox_storage::crypto::{EncryptionConfig, EncryptionKeySpec, EncryptionProvider};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = inspect_wal_frame(data);
    let _ = decode_record(data, 0);
    if let Ok(cfg) = EncryptionConfig::from_aesgcm_keys(
        vec![EncryptionKeySpec {
            name: "fuzz-k1".into(),
            secret: [0x5a; 32],
        }],
        true,
    ) {
        if let Ok(enc) = EncryptionProvider::from_config_deterministic(&cfg, 7) {
            let _ = decode_record_with_crypto(data, 0, Some(&enc));
        }
    }
});
