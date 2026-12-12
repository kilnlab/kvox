//! Structured million-input fuzzing harness & permanent boundary corpus regression gate
//! for all 6 untrusted-input binary/protocol parsers in `kvox`:
//!
//! 1. HTTP/2 frame decoder & RFC 7540/7541 state machine (`h2core/frames.rs`)
//! 2. RFC 7541 dynamic HPACK + Huffman decoder (`hpack.rs`)
//! 3. `fast_proto` zero-alloc `RangeRequest` decoder (`h2grpc/fast_proto.rs`)
//! 4. `KVPX` Peer Wire v2 codec (`kvox-consensus/src/wire.rs`)
//! 5. WAL frame decoder & truncate/bitflip recovery (`kvox-storage/src/codec.rs`)
//! 6. Pure-Rust ASN.1 DER X.509 `CommonName` & SAN extractor (`kvox-server/src/tls.rs`)
//!
//! Default `cargo test` (`make check`) executes the full pinned boundary corpus plus 5,000
//! structure-aware/mutated fuzz iterations per parser (30,000 inputs total, < 1s).
//! Set `KVOX_FUZZ_ITERS=1000000` (or run `make fuzz`) to execute >= 1,000,000 inputs per parser
//! (6,000,000+ total inputs) and verify 0 panics, 0 OOM, 0 infinite loops, and 0 integer overflows.

use std::time::Instant;

use bytes::{BufMut, Bytes, BytesMut};
use kvox_consensus::types::{EntryType, KeySpan, LogEntry, ProposeId, RaftMessage, SpecEntry};
use kvox_consensus::wire::{
    decode_message, decode_message_slice, encode_message, negotiate_handshake, PeerHandshake,
    PEER_HANDSHAKE_LEN,
};
use kvox_proto::etcdserverpb::RangeRequest;
use kvox_server::h2core::fuzz_h2_frames;
use kvox_server::h2grpc::{parse_grpc_timeout, parse_simple_range_payload};
use kvox_server::hpack::{
    huffman_decode, DecodedHeaders, HpackDecoder, HpackError, DEFAULT_HPACK_TABLE_SIZE,
    GRPC_OK_HEADERS_PRIME, GRPC_OK_TRAILERS_PRIME,
};
use kvox_server::tls::{dns_name_matches, extract_cert_common_name, extract_cert_identities};
use kvox_storage::codec::{
    decode_record, decode_record_with_crypto, encode_record_with_crypto, inspect_wal_frame,
    DecodeOutcome, WalCurpSpec, WalEntry, WalHardState, WalRecord, FLAG_ENCRYPTED, FLAG_PLAIN,
    FRAME_MAGIC,
};
use kvox_storage::crypto::{EncryptionConfig, EncryptionKeySpec, EncryptionProvider};
use prost::Message as ProstMessage;
use smallvec::smallvec;

const DEFAULT_CHECK_ITERS: usize = 5_000;

fn fuzz_iters() -> usize {
    std::env::var("KVOX_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_CHECK_ITERS)
}

/// Fast deterministic xorshift64* PRNG (zero external state, reproducible across OS/arch).
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed | 1)
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    #[inline]
    fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    #[inline]
    fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 32) as u8
    }

    fn fill_random(&mut self, buf: &mut Vec<u8>, max_len: usize) {
        buf.clear();
        let len = self.next_usize(max_len + 1);
        buf.reserve(len);
        let mut rem = len;
        while rem >= 8 {
            buf.extend_from_slice(&self.next_u64().to_le_bytes());
            rem -= 8;
        }
        if rem > 0 {
            let tail = self.next_u64().to_le_bytes();
            buf.extend_from_slice(&tail[..rem]);
        }
    }

    fn mutate(&mut self, buf: &mut Vec<u8>, max_len: usize) {
        const INTERESTING_U8: [u8; 10] =
            [0x00, 0x01, 0x04, 0x09, 0x1f, 0x20, 0x7f, 0x80, 0xfe, 0xff];
        const INTERESTING_U32: [[u8; 4]; 6] = [
            0u32.to_be_bytes(),
            1u32.to_be_bytes(),
            0x7fff_ffffu32.to_be_bytes(),
            0x8000_0000u32.to_be_bytes(),
            0xffff_fffeu32.to_be_bytes(),
            u32::MAX.to_be_bytes(),
        ];
        let ops = 1 + self.next_usize(4);
        for _ in 0..ops {
            match self.next_usize(9) {
                0 if !buf.is_empty() => {
                    // Single-bit flip
                    let idx = self.next_usize(buf.len());
                    let bit = 1u8 << self.next_usize(8);
                    buf[idx] ^= bit;
                }
                1 if !buf.is_empty() => {
                    // Byte overwrite with interesting boundary byte
                    let idx = self.next_usize(buf.len());
                    buf[idx] = INTERESTING_U8[self.next_usize(INTERESTING_U8.len())];
                }
                2 if buf.len() >= 4 => {
                    // 4-byte boundary integer splice (BE or LE)
                    let idx = self.next_usize(buf.len() - 3);
                    let mut val = INTERESTING_U32[self.next_usize(INTERESTING_U32.len())];
                    if (self.next_u8() & 1) != 0 {
                        val.reverse();
                    }
                    buf[idx..idx + 4].copy_from_slice(&val);
                }
                3 if !buf.is_empty() => {
                    // Truncate tail
                    let new_len = self.next_usize(buf.len());
                    buf.truncate(new_len);
                }
                4 if buf.len() < max_len => {
                    // Append small random chunk
                    let add = 1 + self.next_usize((max_len - buf.len()).min(16));
                    for _ in 0..add {
                        buf.push(self.next_u8());
                    }
                }
                5 if buf.len() >= 2 => {
                    // Delete interior slice
                    let a = self.next_usize(buf.len());
                    let max_del = (buf.len() - a).min(8);
                    let del = 1 + self.next_usize(max_del);
                    buf.drain(a..a + del);
                }
                6 if buf.len() >= 2 && buf.len() < max_len => {
                    // Duplicate a sub-slice (stresses nested structures / repeated frames)
                    let a = self.next_usize(buf.len());
                    let max_copy = (buf.len() - a).min(max_len - buf.len()).min(16);
                    if max_copy > 0 {
                        let c = 1 + self.next_usize(max_copy);
                        let chunk = buf[a..a + c].to_vec();
                        let pos = self.next_usize(buf.len() + 1);
                        buf.splice(pos..pos, chunk);
                    }
                }
                7 if !buf.is_empty() => {
                    // Random byte overwrite
                    let idx = self.next_usize(buf.len());
                    buf[idx] = self.next_u8();
                }
                _ => {
                    // Insert single interesting byte
                    if buf.len() < max_len {
                        let pos = self.next_usize(buf.len() + 1);
                        let b = INTERESTING_U8[self.next_usize(INTERESTING_U8.len())];
                        buf.insert(pos, b);
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Grammar / seed builders for the 6 parsers
// ---------------------------------------------------------------------------

fn build_h2_frame(ftype: u8, flags: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut out = Vec::with_capacity(9 + len);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.push(ftype);
    out.push(flags);
    out.extend_from_slice(&(sid & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn h2_seed_corpus() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

    // Seed 1: Valid preface + empty SETTINGS + GET /health HEADERS(END_STREAM|END_HEADERS) + PING + WINDOW_UPDATE
    let mut s1 = preface.to_vec();
    s1.extend_from_slice(&build_h2_frame(0x04, 0x00, 0, &[]));
    // :method GET (0x82), :scheme http (0x86), :path / (0x84)
    s1.extend_from_slice(&build_h2_frame(0x01, 0x05, 1, &[0x82, 0x86, 0x84]));
    s1.extend_from_slice(&build_h2_frame(0x06, 0x00, 0, b"12345678"));
    s1.extend_from_slice(&build_h2_frame(0x08, 0x00, 0, &65536u32.to_be_bytes()));
    seeds.push(s1);

    // Seed 2: Fast-path Range POST + DATA(END_STREAM) with valid gRPC 5-byte prefix + RangeRequest
    let mut s2 = preface.to_vec();
    s2.extend_from_slice(&build_h2_frame(0x04, 0x00, 0, &[]));
    let mut hdr = vec![0x83, 0x86, 0x44, 22];
    hdr.extend_from_slice(b"/etcdserverpb.KV/Range");
    s2.extend_from_slice(&build_h2_frame(0x01, 0x04, 1, &hdr));
    let mut grpc_body = vec![0, 0, 0, 0, 5, 0x0a, 3, b'f', b'o', b'o'];
    s2.extend_from_slice(&build_h2_frame(0x00, 0x01, 1, &grpc_body));
    // Second request using indexed dynamic entry 62 (0xbe) + PADDED DATA
    s2.extend_from_slice(&build_h2_frame(0x01, 0x04, 3, &[0x83, 0x86, 0xbe]));
    grpc_body.insert(0, 2); // pad_len = 2
    grpc_body.extend_from_slice(&[0, 0]);
    s2.extend_from_slice(&build_h2_frame(0x00, 0x09, 3, &grpc_body));
    seeds.push(s2);

    // Seed 3: Fragmented HEADERS + CONTINUATION + PRIORITY + RST_STREAM + SETTINGS_INITIAL_WINDOW_SIZE
    let mut s3 = Vec::new();
    let mut settings = Vec::new();
    settings.extend_from_slice(&0x0001u16.to_be_bytes());
    settings.extend_from_slice(&256u32.to_be_bytes());
    settings.extend_from_slice(&0x0004u16.to_be_bytes());
    settings.extend_from_slice(&1024u32.to_be_bytes());
    settings.extend_from_slice(&0x0005u16.to_be_bytes());
    settings.extend_from_slice(&16384u32.to_be_bytes());
    s3.extend_from_slice(&build_h2_frame(0x04, 0x00, 0, &settings));
    // PADDED + PRIORITY HEADERS without END_HEADERS
    let mut ph = vec![1, 0, 0, 0, 0, 16, 0x83, 0x86, 0];
    s3.extend_from_slice(&build_h2_frame(0x01, 0x28, 1, &ph));
    s3.extend_from_slice(&build_h2_frame(0x09, 0x04, 1, &[0x84]));
    s3.extend_from_slice(&build_h2_frame(0x02, 0x00, 3, &[0, 0, 0, 1, 10]));
    s3.extend_from_slice(&build_h2_frame(0x03, 0x00, 1, &0u32.to_be_bytes()));
    ph.clear();
    seeds.push(s3);

    // Seed 4: Adversarial grpc-timeout values (non-ASCII UTF-8 boundary + huge 99999999H)
    let mut s4 = preface.to_vec();
    s4.extend_from_slice(&build_h2_frame(0x04, 0x00, 0, &[]));
    let mut bad_to = vec![0x83, 0x86, 0x44, 22];
    bad_to.extend_from_slice(b"/etcdserverpb.KV/Range");
    bad_to.push(0x00);
    bad_to.push(12);
    bad_to.extend_from_slice(b"grpc-timeout");
    bad_to.push(3);
    bad_to.extend_from_slice("1é".as_bytes());
    s4.extend_from_slice(&build_h2_frame(0x01, 0x04, 1, &bad_to));
    let mut huge_to = vec![0x83, 0x86, 0xbe, 0x00, 12];
    huge_to.extend_from_slice(b"grpc-timeout");
    huge_to.push(9);
    huge_to.extend_from_slice(b"99999999H");
    s4.extend_from_slice(&build_h2_frame(0x01, 0x04, 3, &huge_to));
    seeds.push(s4);

    // Seed 5: Rapid-reset + CONTINUATION flood + trailing HEADERS + unknown extension frame
    let mut s5 = Vec::new();
    s5.extend_from_slice(&build_h2_frame(0x04, 0x00, 0, &[]));
    s5.extend_from_slice(&build_h2_frame(0xfe, 0xff, 0, b"ext-payload"));
    s5.extend_from_slice(&build_h2_frame(0x01, 0x04, 1, &[0x82, 0x86, 0x84]));
    s5.extend_from_slice(&build_h2_frame(0x01, 0x05, 1, &[0x00, 1, b'x', 1, b'y']));
    s5.extend_from_slice(&build_h2_frame(0x07, 0x00, 0, &[0, 0, 0, 1, 0, 0, 0, 0]));
    seeds.push(s5);

    seeds
}

fn hpack_seed_corpus() -> Vec<Vec<u8>> {
    let mut seeds = vec![
        vec![0x82, 0x86, 0x84],
        vec![0x83, 0x86, 0x44, 22]
            .into_iter()
            .chain(*b"/etcdserverpb.KV/Range")
            .collect(),
        GRPC_OK_HEADERS_PRIME.to_vec(),
        GRPC_OK_TRAILERS_PRIME.to_vec(),
        // Dynamic table size update 0, then 4096, then indexed header
        vec![0x20, 0x3f, 0xe1, 0x1f, 0x82, 0x86, 0x84],
        // Huffman-encoded strings + invalid EOS/padding edge cases
        vec![0x82, 0x86, 0x44, 0x84, 0xf1, 0xe3, 0xc2, 0xe5],
        vec![0xff, 0xff, 0xff, 0xff, 0xff],
        // Multi-byte HPACK integer overflow edge case
        vec![0x7f, 0xff, 0xff, 0xff, 0xff, 0x7f],
    ];
    // grpc-timeout non-ASCII UTF-8 & huge value
    let mut t1 = vec![0x83, 0x86, 0x84, 0x00, 12];
    t1.extend_from_slice(b"grpc-timeout");
    t1.push(3);
    t1.extend_from_slice("1é".as_bytes());
    seeds.push(t1);

    let mut t2 = vec![0x83, 0x86, 0x84, 0x40, 14];
    t2.extend_from_slice(b"content-length");
    t2.push(20);
    t2.extend_from_slice(b"18446744073709551615");
    seeds.push(t2);
    seeds
}

fn fast_proto_seed_corpus() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let reqs = [
        RangeRequest {
            key: Bytes::from_static(b"k1"),
            ..Default::default()
        },
        RangeRequest {
            key: Bytes::from_static(b"/registry/pods/default/nginx"),
            limit: 1,
            serializable: true,
            keys_only: true,
            ..Default::default()
        },
        RangeRequest {
            key: Bytes::from_static(b"a"),
            range_end: Bytes::from_static(b"z"),
            limit: 100,
            revision: 42,
            ..Default::default()
        },
        RangeRequest {
            key: Bytes::from_static(b"neg"),
            limit: -1,
            ..Default::default()
        },
    ];
    for r in &reqs {
        seeds.push(r.encode_to_vec());
    }
    // Malformed varints, duplicate keys, huge lengths, truncated payloads
    seeds.push(vec![0x0a, 0x02, b'a', b'b', 0x0a, 0x00]);
    seeds.push(vec![
        0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
    ]);
    seeds.push(vec![
        0x18, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
    ]);
    seeds.push(vec![0x38, 0x02, 0x40, 0x01, 0x0a, 0x01, b'x']);
    seeds
}

fn peer_wire_seed_corpus() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let hs = PeerHandshake::current(1, 0xdead_beef);
    seeds.push(hs.encode().to_vec());

    let msgs = vec![
        RaftMessage::PreVoteReq {
            term: 1,
            candidate_id: 2,
            last_log_index: 10,
            last_log_term: 1,
        },
        RaftMessage::PreVoteResp {
            term: 1,
            from: 2,
            vote_granted: true,
        },
        RaftMessage::RequestVoteReq {
            term: 2,
            candidate_id: 3,
            last_log_index: 11,
            last_log_term: 2,
            is_leader_transfer: true,
        },
        RaftMessage::RequestVoteResp {
            term: 2,
            from: 3,
            vote_granted: true,
            spec_pool: vec![SpecEntry {
                id: ProposeId {
                    client_id: 7,
                    seq_num: 9,
                },
                term: 2,
                data: Bytes::from_static(b"cmd"),
                spans: smallvec![
                    KeySpan::Single(Bytes::from_static(b"k1")),
                    KeySpan::Range {
                        start: Bytes::from_static(b"a"),
                        end: Some(Bytes::from_static(b"z")),
                    },
                    KeySpan::Range {
                        start: Bytes::from_static(b"m"),
                        end: None,
                    },
                    KeySpan::All,
                ],
            }],
        },
        RaftMessage::AppendEntriesReq {
            term: 3,
            leader_id: 1,
            prev_log_index: 5,
            prev_log_term: 2,
            entries: vec![LogEntry {
                index: 6,
                term: 3,
                entry_type: EntryType::Normal,
                propose_id: Some(ProposeId {
                    client_id: 1,
                    seq_num: 2,
                }),
                data: Bytes::from_static(b"payload"),
            }],
            leader_commit: 5,
            send_ms: 100,
            read_round: 1,
        },
        RaftMessage::AppendEntriesReq {
            term: 3,
            leader_id: 1,
            prev_log_index: 5,
            prev_log_term: 2,
            entries: Vec::new(),
            leader_commit: 5,
            send_ms: 100,
            read_round: 2,
        },
        RaftMessage::AppendEntriesResp {
            term: 3,
            from: 2,
            success: true,
            match_index: 6,
            conflict_term: 0,
            conflict_index: 0,
            echo_send_ms: 100,
            echo_read_round: 2,
            peer_clock_ms: 555,
        },
        RaftMessage::InstallSnapshotReq {
            term: 3,
            leader_id: 1,
            last_included_index: 100,
            last_included_term: 3,
            send_ms: 200,
            data: Bytes::from_static(b"snap"),
        },
        RaftMessage::InstallSnapshotResp {
            term: 3,
            from: 2,
            success: true,
            match_index: 100,
            echo_send_ms: 200,
        },
        RaftMessage::TimeoutNow {
            term: 3,
            leader_id: 1,
        },
        RaftMessage::MemberAttrsAnnounce {
            from: 2,
            name: "node2".into(),
            client_urls: vec!["http://127.0.0.1:2379".into()],
        },
        RaftMessage::InstallSnapshotChunkReq {
            term: 3,
            leader_id: 1,
            snapshot_id: 99,
            last_included_index: 100,
            last_included_term: 3,
            offset: 0,
            done: true,
            send_ms: 300,
            data: Bytes::from_static(b"chunk"),
        },
        RaftMessage::InstallSnapshotChunkResp {
            term: 3,
            from: 2,
            snapshot_id: 99,
            accepted: true,
            next_offset: 5,
            done: true,
            match_index: 100,
            echo_send_ms: 300,
        },
        RaftMessage::AlarmReport {
            from: 2,
            activate: true,
            alarm: 1,
        },
        RaftMessage::ReadIndexReq {
            term: 3,
            from: 2,
            req_id: 42,
        },
        RaftMessage::ReadIndexResp {
            term: 3,
            from: 1,
            req_id: 42,
            ok: true,
            read_index: 10,
        },
        RaftMessage::ForwardProposeReq {
            from: 2,
            req_id: 7,
            data: Bytes::from_static(b"fwd"),
            auth_rev: 3,
        },
        RaftMessage::ForwardProposeResp {
            from: 1,
            req_id: 7,
            term: 3,
            status: 0,
            payload: Bytes::from_static(b"ok"),
        },
    ];
    for m in &msgs {
        let mut buf = BytesMut::new();
        encode_message(m, &mut buf);
        seeds.push(buf.to_vec());
    }
    // OOM bomb candidates (`u32::MAX` counts)
    let mut bomb = BytesMut::new();
    bomb.put_u8(5);
    for _ in 0..7 {
        bomb.put_u64_le(1);
    }
    bomb.put_u32_le(u32::MAX);
    seeds.push(bomb.to_vec());
    seeds
}

fn test_encryption_provider(name: &str, key_byte: u8) -> std::sync::Arc<EncryptionProvider> {
    let cfg = EncryptionConfig::from_aesgcm_keys(
        vec![EncryptionKeySpec {
            name: name.to_string(),
            secret: [key_byte; 32],
        }],
        true,
    )
    .expect("valid test encryption config");
    EncryptionProvider::from_config_deterministic(&cfg, 0x0700_5555)
        .expect("deterministic encryption provider")
}

fn wal_codec_seed_corpus(enc: &EncryptionProvider) -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let records = vec![
        WalRecord::EntryBatch(vec![
            WalEntry {
                index: 1,
                term: 1,
                data: Bytes::from_static(b"hello-plain"),
            },
            WalEntry {
                index: 2,
                term: 1,
                data: Bytes::from(vec![0xab; 128]),
            },
        ]),
        WalRecord::HardState(WalHardState {
            term: 7,
            voted_for: Some(2),
        }),
        WalRecord::HardState(WalHardState {
            term: 8,
            voted_for: None,
        }),
        WalRecord::Truncate { keep_through: 50 },
        WalRecord::CurpSpecInsert(WalCurpSpec {
            client_id: 9,
            seq_num: 12,
            term: 3,
            data: Bytes::from_static(b"spec-op"),
        }),
        WalRecord::CurpSpecRemove {
            client_id: 9,
            seq_num: 12,
        },
        WalRecord::CompactPrefix { first_index: 10 },
        WalRecord::ClusterConfig {
            commit_index: 42,
            data: Bytes::from_static(b"cfg"),
        },
        WalRecord::ClusterId(0xdead_beef),
    ];
    for r in &records {
        let mut plain = Vec::new();
        encode_record_with_crypto(r, None, &mut plain).expect("plain encode");
        seeds.push(plain);

        let mut cipher = Vec::new();
        encode_record_with_crypto(r, Some(enc), &mut cipher).expect("enc encode");
        seeds.push(cipher);
    }
    // Crafted EntryBatch frame with valid outer CRC32C and huge inner Entry dlen = u32::MAX
    let mut bad_payload = Vec::new();
    bad_payload.extend_from_slice(&1u32.to_le_bytes()); // count = 1
    bad_payload.extend_from_slice(&1u64.to_le_bytes()); // index
    bad_payload.extend_from_slice(&1u64.to_le_bytes()); // term
    bad_payload.extend_from_slice(&u32::MAX.to_le_bytes()); // huge dlen
    let mut frame = Vec::new();
    frame.extend_from_slice(&FRAME_MAGIC);
    frame.push(2u8); // EntryBatch
    frame.push(FLAG_PLAIN);
    frame.extend_from_slice(&(bad_payload.len() as u32).to_le_bytes());
    let mut h = crc32fast::Hasher::new();
    h.update(&frame[2..8]);
    h.update(&bad_payload);
    frame.extend_from_slice(&h.finalize().to_le_bytes());
    frame.extend_from_slice(&bad_payload);
    seeds.push(frame);
    seeds
}

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = val.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(val);
    out
}

fn x509_der_seed_corpus() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    // Build a syntactically valid minimal X.509 v3 DER cert with CN (UTF8String + BMPString) & SAN (DNS + IPv4 + IPv6)
    for (cn_tag, cn_bytes) in [
        (0x0Cu8, b"admin.kvox.local".as_slice()),
        (0x1Eu8, &[0x00, b'r', 0x00, b'o', 0x00, b'o', 0x00, b't']), // BMPString "root"
        (0x1Eu8, &[0x00, b'x', 0x00]), // Odd-length BMPString edge case
    ] {
        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
        let serial = der_tlv(0x02, &[0x01]);
        let sig_alg = der_tlv(0x30, &der_tlv(0x06, &[0x2a, 0x86, 0x48]));
        let issuer = der_tlv(0x30, &[]);
        let validity = der_tlv(0x30, &[]);
        let cn_oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let cn_val = der_tlv(cn_tag, cn_bytes);
        let mut atv = cn_oid;
        atv.extend_from_slice(&cn_val);
        let rdn = der_tlv(0x31, &der_tlv(0x30, &atv));
        let subject = der_tlv(0x30, &rdn);
        let spki = der_tlv(0x30, &[]);

        // SAN extension: DNS + wildcard DNS + IPv4 + IPv6
        let mut gnames = Vec::new();
        gnames.extend_from_slice(&der_tlv(0x82, b"*.example.com"));
        gnames.extend_from_slice(&der_tlv(0x82, b"node1.kvox.local"));
        gnames.extend_from_slice(&der_tlv(0x87, &[127, 0, 0, 1]));
        gnames.extend_from_slice(&der_tlv(
            0x87,
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ));
        let san_seq = der_tlv(0x30, &gnames);
        let mut ext_body = der_tlv(0x06, &[0x55, 0x1D, 0x11]);
        ext_body.extend_from_slice(&der_tlv(0x01, &[0xff])); // critical = true
        ext_body.extend_from_slice(&der_tlv(0x04, &san_seq));
        let exts = der_tlv(0xA3, &der_tlv(0x30, &der_tlv(0x30, &ext_body)));

        let mut tbs = Vec::new();
        tbs.extend_from_slice(&version);
        tbs.extend_from_slice(&serial);
        tbs.extend_from_slice(&sig_alg);
        tbs.extend_from_slice(&issuer);
        tbs.extend_from_slice(&validity);
        tbs.extend_from_slice(&subject);
        tbs.extend_from_slice(&spki);
        tbs.extend_from_slice(&exts);

        let cert = der_tlv(0x30, &der_tlv(0x30, &tbs));
        seeds.push(cert);
    }
    // Malformed DER length encodings (indefinite 0x80, >4 len bytes 0x85, u32::MAX length)
    seeds.push(vec![0x30, 0x80, 0x00, 0x00]);
    seeds.push(vec![0x30, 0x85, 0xff, 0xff, 0xff, 0xff, 0xff]);
    seeds.push(vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x30, 0x00]);
    seeds
}

// ---------------------------------------------------------------------------
// 1. Pinned permanent high-coverage boundary corpus regression test (`make check`)
// ---------------------------------------------------------------------------

#[test]
fn pinned_boundary_corpus_all_six_parsers() {
    // Regression for audit-caught bug #1: non-ASCII UTF-8 char-boundary panic in `parse_grpc_timeout`.
    assert_eq!(parse_grpc_timeout("1é"), None);
    assert_eq!(parse_grpc_timeout("12€"), None);
    assert_eq!(parse_grpc_timeout("🚀S"), None);
    assert!(parse_grpc_timeout("99999999H").is_some());

    // Target 1: HTTP/2 frames & state machine
    for seed in h2_seed_corpus() {
        fuzz_h2_frames(&seed);
        // Truncate at every prefix boundary
        for cut in 0..seed.len() {
            fuzz_h2_frames(&seed[..cut]);
        }
    }

    // Target 2: HPACK + Huffman
    for seed in hpack_seed_corpus() {
        let mut dec = HpackDecoder::new(DEFAULT_HPACK_TABLE_SIZE);
        let mut out = DecodedHeaders::default();
        let _ = dec.decode_block(&seed, false, 64 * 1024, &mut out);
        let _ = dec.decode_block(&seed, true, 64 * 1024, &mut out);
        let mut hbuf = Vec::new();
        let _ = huffman_decode(&seed, &mut hbuf);
    }
    // Verify Huffman rejects EOS & bad padding strictly
    let mut hbuf = Vec::new();
    assert!(matches!(
        huffman_decode(&[0xff, 0xff, 0xff, 0xff], &mut hbuf),
        Err(HpackError::Compression(_))
    ));

    // Target 3: fast_proto RangeRequest decoder (differential check vs prost)
    for seed in fast_proto_seed_corpus() {
        if let Some((key, ser, ko)) = parse_simple_range_payload(&seed) {
            let req = RangeRequest::decode(seed.as_slice()).expect("valid protobuf");
            assert_eq!(req.key.as_ref(), key);
            assert_eq!(req.serializable, ser);
            assert_eq!(req.keys_only, ko);
            assert!(req.range_end.is_empty());
            assert_eq!(req.revision, 0);
            assert!(req.limit >= 0);
        }
    }

    // Target 4: KVPX Peer Wire v2 codec
    for seed in peer_wire_seed_corpus() {
        let r1 = decode_message_slice(&seed);
        let r2 = decode_message(Bytes::copy_from_slice(&seed));
        assert_eq!(r1.is_ok(), r2.is_ok());
        if let Ok(msg) = r1 {
            let mut enc = BytesMut::new();
            encode_message(&msg, &mut enc);
            let rt = decode_message_slice(&enc).expect("roundtrip decode");
            let mut enc2 = BytesMut::new();
            encode_message(&rt, &mut enc2);
            assert_eq!(enc, enc2);
        }
    }

    // Target 5: WAL codec (plain + AES-256-GCM + bitflip tamper)
    let enc = test_encryption_provider("corpus-k1", 0x42);
    for seed in wal_codec_seed_corpus(&enc) {
        let _ = inspect_wal_frame(&seed);
        let _ = decode_record(&seed, 0);
        let _ = decode_record_with_crypto(&seed, 0, Some(&enc));
        for cut in 0..seed.len().min(32) {
            let _ = inspect_wal_frame(&seed[..cut]);
            let _ = decode_record_with_crypto(&seed[..cut], 0, Some(&enc));
        }
    }

    // Target 6: Pure-Rust ASN.1 DER X.509 CN & SAN extractor
    let x509_seeds = x509_der_seed_corpus();
    let ids0 = extract_cert_identities(&x509_seeds[0]);
    assert_eq!(ids0.common_name.as_deref(), Some("admin.kvox.local"));
    assert_eq!(ids0.dns_names.len(), 2);
    assert_eq!(ids0.ip_addrs.len(), 2);
    assert!(dns_name_matches("*.example.com", "api.example.com"));
    assert!(!dns_name_matches("*.example.com", "a.b.example.com"));
    let ids1 = extract_cert_identities(&x509_seeds[1]);
    assert_eq!(ids1.common_name.as_deref(), Some("root"));
    let ids2 = extract_cert_identities(&x509_seeds[2]);
    assert_eq!(ids2.common_name, None);
    for seed in &x509_seeds {
        for cut in 0..seed.len() {
            let ids = extract_cert_identities(&seed[..cut]);
            assert_eq!(ids.common_name, extract_cert_common_name(&seed[..cut]));
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Six million-input structured/mutated fuzz targets
// ---------------------------------------------------------------------------

#[test]
fn fuzz_target_1_h2_frames_state_machine() {
    let iters = fuzz_iters();
    let seeds = h2_seed_corpus();
    let mut rng = Rng::new(0x1111_0700_0001);
    let mut buf = Vec::with_capacity(512);
    let t0 = Instant::now();

    for i in 0..iters {
        match i % 4 {
            0 => {
                buf.clear();
                buf.extend_from_slice(&seeds[rng.next_usize(seeds.len())]);
                rng.mutate(&mut buf, 512);
            }
            1 => {
                // Structure-aware multi-frame sequence starting with valid empty SETTINGS
                buf.clear();
                buf.extend_from_slice(&build_h2_frame(0x04, 0x00, 0, &[]));
                let nframes = 1 + rng.next_usize(5);
                for _ in 0..nframes {
                    let ftype = rng.next_u8() % 12;
                    let flags = rng.next_u8();
                    let sid = if (rng.next_u8() & 3) == 0 {
                        0
                    } else {
                        ((rng.next_usize(16) as u32) * 2) + 1
                    };
                    let plen = rng.next_usize(48);
                    let mut payload = vec![0u8; plen];
                    for b in &mut payload {
                        *b = rng.next_u8();
                    }
                    buf.extend_from_slice(&build_h2_frame(ftype, flags, sid, &payload));
                }
            }
            2 => {
                // Splice two seeds and mutate
                let a = &seeds[rng.next_usize(seeds.len())];
                let b = &seeds[rng.next_usize(seeds.len())];
                buf.clear();
                let split_a = rng.next_usize(a.len() + 1);
                let split_b = rng.next_usize(b.len() + 1);
                buf.extend_from_slice(&a[..split_a]);
                buf.extend_from_slice(&b[split_b..]);
                rng.mutate(&mut buf, 512);
            }
            _ => rng.fill_random(&mut buf, 256),
        }
        fuzz_h2_frames(&buf);
    }
    eprintln!(
        "[fuzz 1/6 h2_frames] {iters} inputs verified in {:.2}s (0 panics/OOM/overflow)",
        t0.elapsed().as_secs_f64()
    );
}

#[test]
fn fuzz_target_2_hpack_and_huffman() {
    let iters = fuzz_iters();
    let seeds = hpack_seed_corpus();
    let mut rng = Rng::new(0x2222_0700_0002);
    let mut buf = Vec::with_capacity(256);
    let mut huff_out = Vec::with_capacity(256);
    let mut out = DecodedHeaders::default();
    let mut dec = HpackDecoder::new(DEFAULT_HPACK_TABLE_SIZE);
    let t0 = Instant::now();

    for i in 0..iters {
        // Periodically reset decoder to test both cold-start and long-lived dynamic table states.
        if (i & 63) == 0 {
            dec = HpackDecoder::new(if (i & 128) == 0 {
                DEFAULT_HPACK_TABLE_SIZE
            } else {
                256
            });
        }
        match i % 3 {
            0 => {
                buf.clear();
                buf.extend_from_slice(&seeds[rng.next_usize(seeds.len())]);
                rng.mutate(&mut buf, 256);
            }
            1 => {
                let a = &seeds[rng.next_usize(seeds.len())];
                let b = &seeds[rng.next_usize(seeds.len())];
                buf.clear();
                buf.extend_from_slice(&a[..rng.next_usize(a.len() + 1)]);
                buf.extend_from_slice(&b[rng.next_usize(b.len() + 1)..]);
                rng.mutate(&mut buf, 256);
            }
            _ => rng.fill_random(&mut buf, 128),
        }
        let is_trailer = (i & 7) == 0;
        let max_hdr = if (i & 15) == 0 { 128 } else { 64 * 1024 };
        let _ = dec.decode_block(&buf, is_trailer, max_hdr, &mut out);
        huff_out.clear();
        let _ = huffman_decode(&buf, &mut huff_out);
    }
    eprintln!(
        "[fuzz 2/6 hpack+huffman] {iters} inputs verified in {:.2}s (0 panics/OOM/overflow)",
        t0.elapsed().as_secs_f64()
    );
}

#[test]
fn fuzz_target_3_fast_proto_range_differential() {
    let iters = fuzz_iters();
    let seeds = fast_proto_seed_corpus();
    let mut rng = Rng::new(0x3333_0700_0003);
    let mut buf = Vec::with_capacity(256);
    let mut fast_hits = 0usize;
    let t0 = Instant::now();

    for i in 0..iters {
        match i % 3 {
            0 => {
                buf.clear();
                buf.extend_from_slice(&seeds[rng.next_usize(seeds.len())]);
                rng.mutate(&mut buf, 256);
            }
            1 => {
                // Structure-aware protobuf field generator mixing valid/edge RangeRequest tags
                buf.clear();
                let nfields = 1 + rng.next_usize(5);
                for _ in 0..nfields {
                    match rng.next_usize(5) {
                        0 => {
                            let klen = rng.next_usize(24);
                            buf.push(0x0a);
                            buf.push(klen as u8);
                            for _ in 0..klen {
                                buf.push(rng.next_u8());
                            }
                        }
                        1 => {
                            buf.push(0x18);
                            buf.push(rng.next_u8() & 0x7f);
                        }
                        2 => {
                            buf.push(0x38);
                            buf.push(rng.next_u8() & 0x03);
                        }
                        3 => {
                            buf.push(0x40);
                            buf.push(rng.next_u8() & 0x03);
                        }
                        _ => {
                            buf.push(rng.next_u8());
                            buf.push(rng.next_u8());
                        }
                    }
                }
            }
            _ => rng.fill_random(&mut buf, 96),
        }
        if let Some((key, serializable, keys_only)) = parse_simple_range_payload(&buf) {
            fast_hits += 1;
            let req = RangeRequest::decode(buf.as_slice())
                .expect("fast_proto must never accept a payload rejected by prost");
            assert_eq!(req.key.as_ref(), key);
            assert_eq!(req.serializable, serializable);
            assert_eq!(req.keys_only, keys_only);
            assert!(req.range_end.is_empty());
            assert_eq!(req.revision, 0);
            assert!(req.limit >= 0);
            assert_eq!(req.sort_order, 0);
            assert_eq!(req.sort_target, 0);
            assert!(!req.count_only);
        }
    }
    assert!(
        fast_hits > 0,
        "expected fast_proto hits during structured fuzz"
    );
    eprintln!(
        "[fuzz 3/6 fast_proto] {iters} inputs ({fast_hits} differential-verified fast hits) in {:.2}s",
        t0.elapsed().as_secs_f64()
    );
}

#[test]
fn fuzz_target_4_peer_wire_v2_codec() {
    let iters = fuzz_iters();
    let seeds = peer_wire_seed_corpus();
    let mut rng = Rng::new(0x4444_0700_0004);
    let mut buf = Vec::with_capacity(512);
    let mut enc_buf = BytesMut::with_capacity(512);
    let mut enc_buf2 = BytesMut::with_capacity(512);
    let mut decoded_ok = 0usize;
    let t0 = Instant::now();

    for i in 0..iters {
        match i % 3 {
            0 => {
                buf.clear();
                buf.extend_from_slice(&seeds[rng.next_usize(seeds.len())]);
                rng.mutate(&mut buf, 512);
            }
            1 => {
                // Tag-targeted random payload covering all 1..=18 tags
                buf.clear();
                buf.push((rng.next_u8() % 20) + 1);
                let len = rng.next_usize(128);
                for _ in 0..len {
                    buf.push(rng.next_u8());
                }
            }
            _ => rng.fill_random(&mut buf, 160),
        }
        if buf.len() >= PEER_HANDSHAKE_LEN {
            if let Ok(arr) = <[u8; PEER_HANDSHAKE_LEN]>::try_from(&buf[..PEER_HANDSHAKE_LEN]) {
                if let Ok(hs) = PeerHandshake::decode(&arr) {
                    let _ = negotiate_handshake(PeerHandshake::current(1, hs.cluster_id), hs);
                }
            }
        }
        let slice_res = decode_message_slice(&buf);
        let owned_res = decode_message(Bytes::copy_from_slice(&buf));
        assert_eq!(
            slice_res.is_ok(),
            owned_res.is_ok(),
            "decode_message_slice vs decode_message mismatch"
        );
        if let Ok(msg) = slice_res {
            decoded_ok += 1;
            enc_buf.clear();
            encode_message(&msg, &mut enc_buf);
            let rt = decode_message_slice(&enc_buf).expect("re-encoded wire message must decode");
            enc_buf2.clear();
            encode_message(&rt, &mut enc_buf2);
            assert_eq!(enc_buf, enc_buf2);
        }
    }
    assert!(decoded_ok > 0);
    eprintln!(
        "[fuzz 4/6 peer_wire_v2] {iters} inputs ({decoded_ok} roundtrip-verified) in {:.2}s",
        t0.elapsed().as_secs_f64()
    );
}

#[test]
fn fuzz_target_5_wal_codec_recovery_and_encryption() {
    let iters = fuzz_iters();
    let enc = test_encryption_provider("fuzz-wal-k1", 0x5a);
    let seeds = wal_codec_seed_corpus(&enc);
    let mut rng = Rng::new(0x5555_0700_0005);
    let mut buf = Vec::with_capacity(512);
    let mut ok_frames = 0usize;
    let t0 = Instant::now();

    for i in 0..iters {
        match i % 3 {
            0 => {
                buf.clear();
                buf.extend_from_slice(&seeds[rng.next_usize(seeds.len())]);
                rng.mutate(&mut buf, 512);
            }
            1 => {
                // Craft frames with VALID magic + VALID outer CRC32C and mutated/random payload to reach inner decoders!
                let kind = (rng.next_u8() % 8) + 1;
                let flag = if (rng.next_u8() & 1) == 0 {
                    FLAG_PLAIN
                } else {
                    FLAG_ENCRYPTED
                };
                let plen = rng.next_usize(96);
                let mut payload = vec![0u8; plen];
                for b in &mut payload {
                    *b = rng.next_u8();
                }
                buf.clear();
                buf.extend_from_slice(&FRAME_MAGIC);
                buf.push(kind);
                buf.push(flag);
                buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                let mut h = crc32fast::Hasher::new();
                h.update(&buf[2..8]);
                h.update(&payload);
                buf.extend_from_slice(&h.finalize().to_le_bytes());
                buf.extend_from_slice(&payload);
            }
            _ => rng.fill_random(&mut buf, 160),
        }
        let meta = inspect_wal_frame(&buf);
        let _plain = decode_record(&buf, 0);
        let dec = decode_record_with_crypto(&buf, 0, Some(&enc));
        if let Ok(DecodeOutcome::Record { consumed, .. }) = dec {
            ok_frames += 1;
            let m = meta
                .expect("inspect_wal_frame I/O ok")
                .expect("inspect_wal_frame meta ok whenever decode succeeds");
            assert_eq!(m.consumed, consumed);
        }
    }
    assert!(ok_frames > 0);
    eprintln!(
        "[fuzz 5/6 wal_codec] {iters} inputs ({ok_frames} valid plain+enc frames) in {:.2}s",
        t0.elapsed().as_secs_f64()
    );
}

#[test]
fn fuzz_target_6_x509_der_extractor() {
    let iters = fuzz_iters();
    let seeds = x509_der_seed_corpus();
    let mut rng = Rng::new(0x6666_0700_0006);
    let mut buf = Vec::with_capacity(512);
    let mut extracted_cn = 0usize;
    let t0 = Instant::now();

    for i in 0..iters {
        match i % 3 {
            0 => {
                buf.clear();
                buf.extend_from_slice(&seeds[rng.next_usize(seeds.len())]);
                rng.mutate(&mut buf, 512);
            }
            1 => {
                // Random nested DER SEQUENCE/SET/OCTET/OID TLV tree
                let leaf_len = rng.next_usize(32);
                let mut leaf = vec![0u8; leaf_len];
                for b in &mut leaf {
                    *b = rng.next_u8();
                }
                let mut cur = der_tlv(rng.next_u8(), &leaf);
                let depth = 1 + rng.next_usize(5);
                for _ in 0..depth {
                    let tag = match rng.next_usize(5) {
                        0 => 0x30,
                        1 => 0x31,
                        2 => 0xA3,
                        3 => 0x04,
                        _ => rng.next_u8(),
                    };
                    cur = der_tlv(tag, &cur);
                }
                buf.clear();
                buf.extend_from_slice(&cur);
            }
            _ => rng.fill_random(&mut buf, 192),
        }
        let ids = extract_cert_identities(&buf);
        let cn = extract_cert_common_name(&buf);
        assert_eq!(ids.common_name, cn);
        if cn.is_some() {
            extracted_cn += 1;
        }
        for dns in &ids.dns_names {
            let _ = dns_name_matches(dns, "api.example.com");
            let _ = dns_name_matches("*.example.com", dns);
        }
    }
    assert!(extracted_cn > 0);
    eprintln!(
        "[fuzz 6/6 x509_der] {iters} inputs ({extracted_cn} CN extracted) in {:.2}s",
        t0.elapsed().as_secs_f64()
    );
}
