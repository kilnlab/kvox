fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protos = &[
        "proto/mvccpb/kv.proto",
        "proto/authpb/auth.proto",
        "proto/etcdserverpb/rpc.proto",
        "proto/kvox/curp.proto",
        "proto/grpc/health/v1/health.proto",
        "proto/v3lockpb/v3lock.proto",
        "proto/v3electionpb/v3election.proto",
    ];
    for p in protos {
        println!("cargo:rerun-if-changed={p}");
    }

    // Use bytes::Bytes for all protobuf `bytes` fields to achieve zero-copy
    // sharing across MVCC, Watch, WAL, and gRPC request/response boundaries.
    tonic_build::configure()
        .bytes(["."])
        .build_server(true)
        .build_client(true)
        .compile_protos(protos, &["proto"])?;

    Ok(())
}
