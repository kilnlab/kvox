#![no_main]
use kvox_server::tls::{dns_name_matches, extract_cert_common_name, extract_cert_identities};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let ids = extract_cert_identities(data);
    let cn = extract_cert_common_name(data);
    assert_eq!(ids.common_name, cn);
    for dns in &ids.dns_names {
        let _ = dns_name_matches(dns, "api.example.com");
    }
});
