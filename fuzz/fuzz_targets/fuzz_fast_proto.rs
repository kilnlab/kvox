#![no_main]
use kvox_proto::etcdserverpb::RangeRequest;
use kvox_server::h2grpc::parse_simple_range_payload;
use libfuzzer_sys::fuzz_target;
use prost::Message;

fuzz_target!(|data: &[u8]| {
    if let Some((key, serializable, keys_only)) = parse_simple_range_payload(data) {
        let req = RangeRequest::decode(data).expect("fast_proto accepted invalid protobuf");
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
});
