#![no_main]
use bytes::{Bytes, BytesMut};
use kvox_consensus::wire::{
    decode_message, decode_message_slice, encode_message, negotiate_handshake, PeerHandshake,
    PEER_HANDSHAKE_LEN,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.len() >= PEER_HANDSHAKE_LEN {
        if let Ok(arr) = <[u8; PEER_HANDSHAKE_LEN]>::try_from(&data[..PEER_HANDSHAKE_LEN]) {
            if let Ok(hs) = PeerHandshake::decode(&arr) {
                let local = PeerHandshake::current(1, hs.cluster_id);
                let _ = negotiate_handshake(local, hs);
            }
        }
    }
    let slice_res = decode_message_slice(data);
    let owned_res = decode_message(Bytes::copy_from_slice(data));
    assert_eq!(slice_res.is_ok(), owned_res.is_ok());
    if let Ok(msg) = slice_res {
        let mut buf = BytesMut::new();
        encode_message(&msg, &mut buf);
        let roundtrip = decode_message_slice(&buf).expect("re-encoded peer message must decode");
        let mut buf2 = BytesMut::new();
        encode_message(&roundtrip, &mut buf2);
        assert_eq!(buf, buf2);
    }
});
