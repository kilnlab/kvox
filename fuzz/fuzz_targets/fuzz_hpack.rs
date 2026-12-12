#![no_main]
use kvox_server::hpack::{huffman_decode, DecodedHeaders, HpackDecoder, DEFAULT_HPACK_TABLE_SIZE};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut dec = HpackDecoder::new(DEFAULT_HPACK_TABLE_SIZE);
    let mut out = DecodedHeaders::default();
    let _ = dec.decode_block(data, false, 64 * 1024, &mut out);
    let _ = dec.decode_block(data, true, 64 * 1024, &mut out);

    // Also feed split multi-block sequences to stress dynamic table updates & evictions.
    if data.len() > 2 {
        let mid = data.len() / 2;
        let _ = dec.decode_block(&data[..mid], false, 4096, &mut out);
        let _ = dec.decode_block(&data[mid..], false, 4096, &mut out);
    }

    let mut huff_out = Vec::new();
    let _ = huffman_decode(data, &mut huff_out);
});
