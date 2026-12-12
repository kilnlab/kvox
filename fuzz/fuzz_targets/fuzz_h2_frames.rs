#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    kvox_server::h2core::fuzz_h2_frames(data);
});
