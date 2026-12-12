use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn dispatch_fast_kv_slice(
    sid: u32,
    method: FastKvMethod,
    auth_token: Option<&str>,
    raw_frame: &[u8],
    owned_raw: Option<Bytes>,
    permits: SmallVec<[OwnedSemaphorePermit; 4]>,
    rpc_t0: Instant,
    deadline: Option<tokio::time::Instant>,
    st: &mut H2ConnState,
    node: &Arc<KvoxNode>,
    svc: &GrpcService,
    peer_cn: Option<&Arc<str>>,
    write_done_tx: &mpsc::Sender<(u32, u64, NodeResult<CommandResult>)>,
    bridge_out_tx: &mpsc::Sender<BridgeOutMsg>,
    max_req_bytes: usize,
    inline_range_ok: &mut u64,
    inline_range_err: &mut u64,
) {
    if raw_frame.len() < 5 {
        st.send_grpc_status(sid, &Status::internal("truncated gRPC frame"));
        st.metrics_batch.grpc_err += 1;
        return;
    }
    let compressed = raw_frame[0];
    let msg_len =
        u32::from_be_bytes([raw_frame[1], raw_frame[2], raw_frame[3], raw_frame[4]]) as usize;
    if msg_len > max_req_bytes {
        st.send_grpc_status(
            sid,
            &Status::resource_exhausted("etcdserver: request is too large"),
        );
        st.metrics_batch.grpc_err += 1;
        return;
    }
    if compressed != 0 {
        st.send_grpc_status(
            sid,
            &Status::unimplemented("compressed flag set without grpc-encoding"),
        );
        st.metrics_batch.grpc_err += 1;
        return;
    }
    if raw_frame.len() < 5 + msg_len {
        st.send_grpc_status(sid, &Status::internal("incomplete gRPC frame payload"));
        st.metrics_batch.grpc_err += 1;
        return;
    }
    let payload_slice = &raw_frame[5..5 + msg_len];
    let materialize_payload = || -> Bytes {
        match &owned_raw {
            Some(r) => r.slice(5..5 + msg_len),
            None => Bytes::copy_from_slice(payload_slice),
        }
    };
    let creds = extract_unary_auth_creds(node, auth_token, peer_cn);

    match method {
        FastKvMethod::Range => {
            if let Some((key_slice, serializable, keys_only)) =
                crate::h2grpc::parse_simple_range_payload(payload_slice)
            {
                if !serializable && node.is_learner() {
                    st.send_grpc_status(
                        sid,
                        &Status::failed_precondition("etcdserver: rpc not supported for learner"),
                    );
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
                if node.is_auth_enabled() {
                    if let Err(e) = node.check_kv_permission(&creds, key_slice, &[], false) {
                        st.send_grpc_status(sid, &map_node_err(e));
                        st.metrics_batch.grpc_err += 1;
                        return;
                    }
                }
                if !serializable
                    && (node.is_draining()
                        || (!node.is_leader() && !node.can_follower_read_index()))
                {
                    spawn_kv_fallback_core(
                        sid,
                        svc.clone(),
                        Arc::clone(node),
                        FallbackKvReq {
                            method: FastKvMethod::Range,
                            payload: materialize_payload(),
                            creds,
                        },
                        bridge_out_tx.clone(),
                        deadline,
                        rpc_t0,
                        permits,
                    );
                    return;
                }

                let cid = node.cfg.cluster_id;
                let mid = node.cfg.node_id;
                st.enc_buf.clear();
                if let Some(inline_res) =
                    node.try_inline_fast_get_with(key_slice, serializable, |rev, raft_term, kv| {
                        st.enc_buf.clear();
                        encode_range_single_slice_into(
                            cid,
                            mid,
                            rev,
                            raft_term,
                            kv,
                            keys_only,
                            &mut st.enc_buf,
                        );
                    })
                {
                    st.metrics_batch.kv_range += 1;
                    match inline_res {
                        Ok(((), was_lease)) => {
                            if was_lease {
                                st.metrics_batch.lease_hits += 1;
                            }
                            st.send_enc_buf_grpc_unary(sid);
                            *inline_range_ok += 1;
                        }
                        Err(e) => {
                            st.send_grpc_status(sid, &map_node_err(e));
                            st.metrics_batch.grpc_err += 1;
                            *inline_range_err += 1;
                        }
                    }
                    return;
                }

                // Batched linearizable ReadIndex (default `--lease-read=false`): zero heap
                // allocation for keys <= 64B and lazy fallback payload construction!
                st.metrics_batch.kv_range += 1;
                let key = SmallVec::from_slice(key_slice);
                st.staged_batch_reads.push(StagedBatchRead {
                    sid,
                    kind: PendingReadKind::SingleKey { key, keys_only },
                    fallback_payload: None,
                    fallback_method: FastKvMethod::Range,
                    creds,
                    permits,
                    rpc_t0,
                    deadline,
                });
                return;
            }

            let payload_bytes = materialize_payload();
            let req = match etcdserverpb::RangeRequest::decode(payload_bytes.clone()) {
                Ok(r) => r,
                Err(e) => {
                    st.send_grpc_status(
                        sid,
                        &Status::invalid_argument(format!("invalid RangeRequest: {e}")),
                    );
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
            };
            if !req.serializable && node.is_learner() {
                st.send_grpc_status(
                    sid,
                    &Status::failed_precondition("etcdserver: rpc not supported for learner"),
                );
                st.metrics_batch.grpc_err += 1;
                return;
            }
            if node.is_auth_enabled() {
                if let Err(e) = node.check_kv_permission(&creds, &req.key, &req.range_end, false) {
                    st.send_grpc_status(sid, &map_node_err(e));
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
            }
            let serializable = req.serializable;
            let keys_only = req.keys_only;
            if !serializable
                && (node.is_draining() || (!node.is_leader() && !node.can_follower_read_index()))
            {
                spawn_kv_fallback_core(
                    sid,
                    svc.clone(),
                    Arc::clone(node),
                    FallbackKvReq {
                        method: FastKvMethod::Range,
                        payload: payload_bytes,
                        creds,
                    },
                    bridge_out_tx.clone(),
                    deadline,
                    rpc_t0,
                    permits,
                );
                return;
            }

            let is_simple_single = req.range_end.is_empty()
                && req.revision == 0
                && !req.count_only
                && req.min_mod_revision <= 0
                && req.max_mod_revision <= 0
                && req.min_create_revision <= 0
                && req.max_create_revision <= 0;

            if is_simple_single {
                let cid = node.cfg.cluster_id;
                let mid = node.cfg.node_id;
                if let Some(inline_res) =
                    node.try_inline_fast_get_with(&req.key, serializable, |rev, raft_term, kv| {
                        st.enc_buf.clear();
                        encode_range_single_slice_into(
                            cid,
                            mid,
                            rev,
                            raft_term,
                            kv,
                            keys_only,
                            &mut st.enc_buf,
                        );
                    })
                {
                    st.metrics_batch.kv_range += 1;
                    match inline_res {
                        Ok(((), was_lease)) => {
                            if was_lease {
                                st.metrics_batch.lease_hits += 1;
                            }
                            st.send_enc_buf_grpc_unary(sid);
                            *inline_range_ok += 1;
                        }
                        Err(e) => {
                            st.send_grpc_status(sid, &map_node_err(e));
                            st.metrics_batch.grpc_err += 1;
                            *inline_range_err += 1;
                        }
                    }
                    return;
                }
                st.metrics_batch.kv_range += 1;
                st.staged_batch_reads.push(StagedBatchRead {
                    sid,
                    kind: PendingReadKind::SingleKey {
                        key: SmallVec::from_slice(&req.key),
                        keys_only,
                    },
                    fallback_payload: Some(payload_bytes),
                    fallback_method: FastKvMethod::Range,
                    creds,
                    permits,
                    rpc_t0,
                    deadline,
                });
                return;
            }

            let cmd = RangeCmd::from_proto(req);
            if serializable {
                st.metrics_batch.kv_range += 1;
                let elapsed_ns = rpc_t0.elapsed().as_nanos() as u64;
                let cid = node.cfg.cluster_id;
                let mid = node.cfg.node_id;
                let raft_term = node.current_term();
                let range_res = match node.mvcc.fast_range_with(&cmd, |rev, kvs, more, count| {
                    st.enc_buf.clear();
                    encode_range_slices_into(
                        cid,
                        mid,
                        raft_term,
                        rev,
                        kvs,
                        more,
                        count,
                        keys_only,
                        &mut st.enc_buf,
                    );
                }) {
                    Ok(Some(())) => Ok(()),
                    Ok(None) => node.mvcc.range(&cmd).map(|out| {
                        st.enc_buf.clear();
                        encode_range_output_into(
                            cid,
                            mid,
                            raft_term,
                            &out,
                            keys_only,
                            &mut st.enc_buf,
                        );
                    }),
                    Err(e) => Err(e),
                };
                match range_res {
                    Ok(()) => {
                        st.send_enc_buf_grpc_unary(sid);
                        st.metrics_batch.grpc_ok += 1;
                        st.metrics_batch.range_hist.record_ns(elapsed_ns);
                        st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                    }
                    Err(e) => {
                        st.send_grpc_status(sid, &map_node_err(NodeError::Mvcc(e)));
                        st.metrics_batch.grpc_err += 1;
                        st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                    }
                }
                return;
            }

            if node.shared.lease_read_enabled
                && node.shared.is_leader.load(Ordering::Acquire)
                && node.shared.term_ready.load(Ordering::Acquire)
            {
                let term_before = node.shared.term.load(Ordering::Acquire);
                let single_node = node.shared.voter_count.load(Ordering::Acquire) == 1;
                let valid_now =
                    single_node || node.shared.lease_valid_until_ms.load(Ordering::Acquire) > 0;
                let req_idx = node
                    .shared
                    .commit_index
                    .load(Ordering::Acquire)
                    .max(node.shared.max_curp_log_index.load(Ordering::Acquire));
                if valid_now && node.shared.applied_index.load(Ordering::Acquire) >= req_idx {
                    let cid = node.cfg.cluster_id;
                    let mid = node.cfg.node_id;
                    let res = match node.mvcc.fast_range_with(&cmd, |rev, kvs, more, count| {
                        st.enc_buf.clear();
                        encode_range_slices_into(
                            cid,
                            mid,
                            term_before,
                            rev,
                            kvs,
                            more,
                            count,
                            keys_only,
                            &mut st.enc_buf,
                        );
                    }) {
                        Ok(Some(())) => Ok(()),
                        Ok(None) => node.mvcc.range(&cmd).map(|out| {
                            st.enc_buf.clear();
                            encode_range_output_into(
                                cid,
                                mid,
                                term_before,
                                &out,
                                keys_only,
                                &mut st.enc_buf,
                            );
                        }),
                        Err(e) => Err(e),
                    };
                    let still_valid = single_node || {
                        std::sync::atomic::fence(Ordering::Acquire);
                        node.shared.is_leader.load(Ordering::Acquire)
                            && node.shared.term_ready.load(Ordering::Acquire)
                            && node.shared.term.load(Ordering::Acquire) == term_before
                            && node.clock.now_ms()
                                < node.shared.lease_valid_until_ms.load(Ordering::Acquire)
                    };
                    if still_valid {
                        st.metrics_batch.kv_range += 1;
                        st.metrics_batch.lease_hits += 1;
                        let elapsed_ns = rpc_t0.elapsed().as_nanos() as u64;
                        match res {
                            Ok(()) => {
                                st.send_enc_buf_grpc_unary(sid);
                                st.metrics_batch.grpc_ok += 1;
                                st.metrics_batch.range_hist.record_ns(elapsed_ns);
                                st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                            }
                            Err(e) => {
                                st.send_grpc_status(sid, &map_node_err(NodeError::Mvcc(e)));
                                st.metrics_batch.grpc_err += 1;
                                st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                            }
                        }
                        return;
                    }
                }
            }

            st.metrics_batch.kv_range += 1;
            st.staged_batch_reads.push(StagedBatchRead {
                sid,
                kind: PendingReadKind::Range { cmd, keys_only },
                fallback_payload: Some(payload_bytes),
                fallback_method: FastKvMethod::Range,
                creds,
                permits,
                rpc_t0,
                deadline,
            });
        }

        FastKvMethod::Put => {
            let payload_bytes = materialize_payload();
            let req = match etcdserverpb::PutRequest::decode(payload_bytes.clone()) {
                Ok(r) => r,
                Err(e) => {
                    st.send_grpc_status(
                        sid,
                        &Status::invalid_argument(format!("invalid PutRequest: {e}")),
                    );
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
            };
            let auth_rev = if node.is_auth_enabled() {
                if let Err(e) = node.check_put_permission(&creds, &req.key, req.prev_kv, req.lease)
                {
                    st.send_grpc_status(sid, &map_node_err(e));
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
                node.mvcc.auth_revision()
            } else {
                0
            };
            let est_cost = 256 + req.key.len() + req.value.len();
            let direct_leader = node.is_leader() && !node.is_draining();
            let direct_fwd = !node.is_leader() && node.can_peer_forward_writes();
            if (!direct_leader && !direct_fwd) || !node.write_quota_fast_ok(est_cost) {
                spawn_kv_fallback_core(
                    sid,
                    svc.clone(),
                    Arc::clone(node),
                    FallbackKvReq {
                        method: FastKvMethod::Put,
                        payload: payload_bytes,
                        creds,
                    },
                    bridge_out_tx.clone(),
                    deadline,
                    rpc_t0,
                    permits,
                );
                return;
            }
            let cmd = StateMachineCommand::Put(PutCmd {
                key: req.key,
                value: req.value,
                lease: req.lease,
                prev_kv: req.prev_kv,
                ignore_value: req.ignore_value,
                ignore_lease: req.ignore_lease,
            });
            let submit_res = if direct_leader {
                node.try_propose_direct(cmd, sid, write_done_tx.clone())
            } else {
                node.try_forward_propose_direct(cmd, auth_rev, sid, write_done_tx.clone())
            };
            match submit_res {
                Ok(()) => {
                    st.metrics_batch.kv_put += 1;
                    if !direct_leader {
                        st.metrics_batch.peer_forward_writes += 1;
                    }
                    st.pending_writes.insert(
                        sid,
                        PendingH2Write {
                            fallback_req: FallbackKvReq {
                                method: FastKvMethod::Put,
                                payload: payload_bytes,
                                creds,
                            },
                            rpc_t0,
                            deadline,
                            _permits: permits,
                        },
                    );
                }
                Err(_) => {
                    spawn_kv_fallback_core(
                        sid,
                        svc.clone(),
                        Arc::clone(node),
                        FallbackKvReq {
                            method: FastKvMethod::Put,
                            payload: payload_bytes,
                            creds,
                        },
                        bridge_out_tx.clone(),
                        deadline,
                        rpc_t0,
                        permits,
                    );
                }
            }
        }

        FastKvMethod::DeleteRange => {
            let payload_bytes = materialize_payload();
            let req = match etcdserverpb::DeleteRangeRequest::decode(payload_bytes.clone()) {
                Ok(r) => r,
                Err(e) => {
                    st.send_grpc_status(
                        sid,
                        &Status::invalid_argument(format!("invalid DeleteRangeRequest: {e}")),
                    );
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
            };
            let auth_rev = if node.is_auth_enabled() {
                if let Err(e) =
                    node.check_delete_permission(&creds, &req.key, &req.range_end, req.prev_kv)
                {
                    st.send_grpc_status(sid, &map_node_err(e));
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
                node.mvcc.auth_revision()
            } else {
                0
            };
            let direct_leader = node.is_leader() && !node.is_draining();
            let direct_fwd = !node.is_leader() && node.can_peer_forward_writes();
            if !direct_leader && !direct_fwd {
                spawn_kv_fallback_core(
                    sid,
                    svc.clone(),
                    Arc::clone(node),
                    FallbackKvReq {
                        method: FastKvMethod::DeleteRange,
                        payload: payload_bytes,
                        creds,
                    },
                    bridge_out_tx.clone(),
                    deadline,
                    rpc_t0,
                    permits,
                );
                return;
            }
            let cmd = StateMachineCommand::DeleteRange(DeleteRangeCmd {
                key: req.key,
                range_end: req.range_end,
                prev_kv: req.prev_kv,
            });
            let submit_res = if direct_leader {
                node.try_propose_direct(cmd, sid, write_done_tx.clone())
            } else {
                node.try_forward_propose_direct(cmd, auth_rev, sid, write_done_tx.clone())
            };
            match submit_res {
                Ok(()) => {
                    st.metrics_batch.kv_delete += 1;
                    if !direct_leader {
                        st.metrics_batch.peer_forward_writes += 1;
                    }
                    st.pending_writes.insert(
                        sid,
                        PendingH2Write {
                            fallback_req: FallbackKvReq {
                                method: FastKvMethod::DeleteRange,
                                payload: payload_bytes,
                                creds,
                            },
                            rpc_t0,
                            deadline,
                            _permits: permits,
                        },
                    );
                }
                Err(_) => {
                    spawn_kv_fallback_core(
                        sid,
                        svc.clone(),
                        Arc::clone(node),
                        FallbackKvReq {
                            method: FastKvMethod::DeleteRange,
                            payload: payload_bytes,
                            creds,
                        },
                        bridge_out_tx.clone(),
                        deadline,
                        rpc_t0,
                        permits,
                    );
                }
            }
        }

        FastKvMethod::Txn => {
            let payload_bytes = materialize_payload();
            let req = match etcdserverpb::TxnRequest::decode(payload_bytes.clone()) {
                Ok(r) => r,
                Err(e) => {
                    st.send_grpc_status(
                        sid,
                        &Status::invalid_argument(format!("invalid TxnRequest: {e}")),
                    );
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
            };
            let txn_cmd = match TxnCmd::try_from_proto(req) {
                Ok(c) => c,
                Err(msg) => {
                    st.send_grpc_status(sid, &Status::invalid_argument(msg));
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
            };
            let auth_rev = if node.is_auth_enabled() {
                if let Err(e) = node.check_txn_permission(&creds, &txn_cmd) {
                    st.send_grpc_status(sid, &map_node_err(e));
                    st.metrics_batch.grpc_err += 1;
                    return;
                }
                node.mvcc.auth_revision()
            } else {
                0
            };
            if txn_cmd.is_readonly() {
                if node.is_draining() || (!node.is_leader() && !node.can_follower_read_index()) {
                    spawn_kv_fallback_core(
                        sid,
                        svc.clone(),
                        Arc::clone(node),
                        FallbackKvReq {
                            method: FastKvMethod::Txn,
                            payload: payload_bytes,
                            creds,
                        },
                        bridge_out_tx.clone(),
                        deadline,
                        rpc_t0,
                        permits,
                    );
                    return;
                }
                st.metrics_batch.kv_txn += 1;
                if node.shared.lease_read_enabled
                    && node.shared.is_leader.load(Ordering::Acquire)
                    && node.shared.term_ready.load(Ordering::Acquire)
                {
                    let term_before = node.shared.term.load(Ordering::Acquire);
                    let single_node = node.shared.voter_count.load(Ordering::Acquire) == 1;
                    let valid_now =
                        single_node || node.shared.lease_valid_until_ms.load(Ordering::Acquire) > 0;
                    let req_idx = node
                        .shared
                        .commit_index
                        .load(Ordering::Acquire)
                        .max(node.shared.max_curp_log_index.load(Ordering::Acquire));
                    if valid_now && node.shared.applied_index.load(Ordering::Acquire) >= req_idx {
                        let res = node.mvcc.eval_readonly_txn(&txn_cmd);
                        let still_valid = single_node || {
                            std::sync::atomic::fence(Ordering::Acquire);
                            node.shared.is_leader.load(Ordering::Acquire)
                                && node.shared.term_ready.load(Ordering::Acquire)
                                && node.shared.term.load(Ordering::Acquire) == term_before
                                && node.clock.now_ms()
                                    < node.shared.lease_valid_until_ms.load(Ordering::Acquire)
                        };
                        if still_valid {
                            let elapsed_ns = rpc_t0.elapsed().as_nanos() as u64;
                            st.metrics_batch.lease_hits += 1;
                            match res {
                                Ok(out) => {
                                    st.enc_buf.clear();
                                    encode_txn_output_into(
                                        node.cfg.cluster_id,
                                        node.cfg.node_id,
                                        term_before,
                                        &out,
                                        &mut st.enc_buf,
                                    );
                                    st.send_enc_buf_grpc_unary(sid);
                                    st.metrics_batch.grpc_ok += 1;
                                    st.metrics_batch.txn_hist.record_ns(elapsed_ns);
                                    st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                                Err(e) => {
                                    st.send_grpc_status(sid, &map_node_err(NodeError::Mvcc(e)));
                                    st.metrics_batch.grpc_err += 1;
                                    st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                }
                            }
                            return;
                        }
                    }
                }
                st.staged_batch_reads.push(StagedBatchRead {
                    sid,
                    kind: PendingReadKind::ReadOnlyTxn { cmd: txn_cmd },
                    fallback_payload: Some(payload_bytes),
                    fallback_method: FastKvMethod::Txn,
                    creds,
                    permits,
                    rpc_t0,
                    deadline,
                });
                return;
            }

            let est_cost = txn_cmd.estimated_write_bytes();
            let direct_leader = node.is_leader() && !node.is_draining();
            let direct_fwd = !node.is_leader() && node.can_peer_forward_writes();
            if (!direct_leader && !direct_fwd)
                || (est_cost > 0 && !node.write_quota_fast_ok(est_cost))
            {
                spawn_kv_fallback_core(
                    sid,
                    svc.clone(),
                    Arc::clone(node),
                    FallbackKvReq {
                        method: FastKvMethod::Txn,
                        payload: payload_bytes,
                        creds,
                    },
                    bridge_out_tx.clone(),
                    deadline,
                    rpc_t0,
                    permits,
                );
                return;
            }
            let cmd = StateMachineCommand::Txn(txn_cmd);
            let submit_res = if direct_leader {
                node.try_propose_direct(cmd, sid, write_done_tx.clone())
            } else {
                node.try_forward_propose_direct(cmd, auth_rev, sid, write_done_tx.clone())
            };
            match submit_res {
                Ok(()) => {
                    st.metrics_batch.kv_txn += 1;
                    if !direct_leader {
                        st.metrics_batch.peer_forward_writes += 1;
                    }
                    st.pending_writes.insert(
                        sid,
                        PendingH2Write {
                            fallback_req: FallbackKvReq {
                                method: FastKvMethod::Txn,
                                payload: payload_bytes,
                                creds,
                            },
                            rpc_t0,
                            deadline,
                            _permits: permits,
                        },
                    );
                }
                Err(_) => {
                    spawn_kv_fallback_core(
                        sid,
                        svc.clone(),
                        Arc::clone(node),
                        FallbackKvReq {
                            method: FastKvMethod::Txn,
                            payload: payload_bytes,
                            creds,
                        },
                        bridge_out_tx.clone(),
                        deadline,
                        rpc_t0,
                        permits,
                    );
                }
            }
        }
    }
}

pub(super) fn resolve_pending_reads(
    st: &mut H2ConnState,
    node: &Arc<KvoxNode>,
    svc: &GrpcService,
    bridge_out_tx: &mpsc::Sender<BridgeOutMsg>,
    cluster_id: u64,
    member_id: u64,
) {
    // O(1) zero-syscall fast exit when the oldest pending batch is still awaiting its
    // ReadIndex heartbeat and has no `grpc-timeout` deadlines.
    if st.pending_reads.len() == 1 {
        if let Some(front) = st.pending_reads.front() {
            if !front.has_deadlines {
                if let PendingReadStage::WaitingReadIndex { slot, .. } = &front.stage {
                    if slot.poll_ready().is_none() {
                        return;
                    }
                }
            }
        }
    }

    let cur_applied = node.applied_index();
    let cur_term = node.current_term();
    let now_t = Instant::now();
    let any_deadlines = st.pending_reads.iter().any(|b| b.has_deadlines);
    let now_tokio = any_deadlines.then(tokio::time::Instant::now);

    let batch_count = st.pending_reads.len();
    for _ in 0..batch_count {
        let Some(mut batch) = st.pending_reads.pop_front() else {
            break;
        };
        if batch.items.is_empty() {
            continue;
        }
        if batch.has_deadlines {
            if let Some(nt) = now_tokio {
                let mut i = 0;
                while i < batch.items.len() {
                    if batch.items[i].deadline.is_some_and(|dl| nt >= dl) {
                        let expired = batch.items.remove(i);
                        st.send_grpc_status(
                            expired.sid,
                            &Status::deadline_exceeded("grpc-timeout deadline exceeded"),
                        );
                        st.metrics_batch.grpc_err += 1;
                        st.metrics_batch.grpc_hist.record_ns(
                            now_t.saturating_duration_since(expired.rpc_t0).as_nanos() as u64,
                        );
                    } else {
                        i += 1;
                    }
                }
                if batch.items.is_empty() {
                    continue;
                }
            }
        }

        let mut transition_to_applied: Option<(u64, u64)> = None;
        let mut ready_to_exec: Option<u64> = None;
        let mut err_to_handle: Option<NodeError> = None;

        match &batch.stage {
            PendingReadStage::WaitingReadIndex { slot, enroll_term } => {
                if let Some(slot_res) = slot.poll_ready() {
                    match node.interpret_read_slot(slot_res, *enroll_term) {
                        Ok((t, req_idx)) => {
                            if cur_applied >= req_idx {
                                ready_to_exec = Some(t);
                            } else {
                                transition_to_applied = Some((req_idx, t));
                            }
                        }
                        Err(e) => err_to_handle = Some(e),
                    }
                }
            }
            PendingReadStage::WaitingApplied {
                required_index,
                term,
            } => {
                if node.is_poisoned() {
                    err_to_handle = Some(NodeError::Storage(kvox_storage::StorageError::Io(
                        io::Error::other("node poisoned after persistence failure"),
                    )));
                } else if cur_applied >= *required_index {
                    ready_to_exec = Some(*term);
                } else if cur_term != *term
                    || node.is_learner()
                    || (!node.is_leader() && node.leader_id().is_none())
                {
                    err_to_handle = Some(NodeError::Consensus(
                        kvox_consensus::ConsensusError::NotLeader {
                            leader_id: node.leader_id(),
                        },
                    ));
                }
            }
        }

        if let Some((req_idx, t)) = transition_to_applied {
            batch.stage = PendingReadStage::WaitingApplied {
                required_index: req_idx,
                term: t,
            };
            st.pending_reads.push_back(batch);
            continue;
        }

        if let Some(err) = err_to_handle {
            let retryable = is_read_retryable_err(&err);
            let err_status = (!retryable).then(|| map_node_err(err));
            for item in batch.items {
                if retryable {
                    let sid = item.sid;
                    let deadline = item.deadline;
                    let rpc_t0 = item.rpc_t0;
                    let (fallback_req, permits) = item.into_fallback_parts();
                    spawn_kv_fallback_core(
                        sid,
                        svc.clone(),
                        Arc::clone(node),
                        fallback_req,
                        bridge_out_tx.clone(),
                        deadline,
                        rpc_t0,
                        permits,
                    );
                } else if let Some(ref st_err) = err_status {
                    st.send_grpc_status(item.sid, st_err);
                    st.metrics_batch.grpc_err += 1;
                    st.metrics_batch
                        .grpc_hist
                        .record_ns(now_t.saturating_duration_since(item.rpc_t0).as_nanos() as u64);
                }
            }
            continue;
        }

        if let Some(raft_term) = ready_to_exec {
            let recheck_follower_auth = batch.is_follower_read && node.is_auth_enabled();
            for item in batch.items {
                let elapsed_ns = now_t.saturating_duration_since(item.rpc_t0).as_nanos() as u64;
                match item.kind {
                    PendingReadKind::SingleKey { key, keys_only } => {
                        if recheck_follower_auth {
                            if let Err(e) = node.check_kv_permission(&item.creds, &key, &[], false)
                            {
                                st.send_grpc_status(item.sid, &map_node_err(e));
                                st.metrics_batch.grpc_err += 1;
                                st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                continue;
                            }
                        }
                        match node.mvcc.fast_point_read_with(&key, |rev, kv| {
                            st.enc_buf.clear();
                            encode_range_single_slice_into(
                                cluster_id,
                                member_id,
                                rev,
                                raft_term,
                                kv,
                                keys_only,
                                &mut st.enc_buf,
                            );
                        }) {
                            Ok(()) => {
                                st.send_enc_buf_grpc_unary(item.sid);
                                st.metrics_batch.grpc_ok += 1;
                                st.metrics_batch.range_hist.record_ns(elapsed_ns);
                                st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                            }
                            Err(e) => {
                                st.send_grpc_status(item.sid, &map_node_err(NodeError::Mvcc(e)));
                                st.metrics_batch.grpc_err += 1;
                                st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                            }
                        }
                    }
                    PendingReadKind::Range { cmd, keys_only } => {
                        if recheck_follower_auth {
                            if let Err(e) = node.check_kv_permission(
                                &item.creds,
                                &cmd.key,
                                &cmd.range_end,
                                false,
                            ) {
                                st.send_grpc_status(item.sid, &map_node_err(e));
                                st.metrics_batch.grpc_err += 1;
                                st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                continue;
                            }
                        }
                        let range_res =
                            match node.mvcc.fast_range_with(&cmd, |rev, kvs, more, count| {
                                st.enc_buf.clear();
                                encode_range_slices_into(
                                    cluster_id,
                                    member_id,
                                    raft_term,
                                    rev,
                                    kvs,
                                    more,
                                    count,
                                    keys_only,
                                    &mut st.enc_buf,
                                );
                            }) {
                                Ok(Some(())) => Ok(()),
                                Ok(None) => node.mvcc.range(&cmd).map(|out| {
                                    st.enc_buf.clear();
                                    encode_range_output_into(
                                        cluster_id,
                                        member_id,
                                        raft_term,
                                        &out,
                                        keys_only,
                                        &mut st.enc_buf,
                                    );
                                }),
                                Err(e) => Err(e),
                            };
                        match range_res {
                            Ok(()) => {
                                st.send_enc_buf_grpc_unary(item.sid);
                                st.metrics_batch.grpc_ok += 1;
                                st.metrics_batch.range_hist.record_ns(elapsed_ns);
                                st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                            }
                            Err(e) => {
                                st.send_grpc_status(item.sid, &map_node_err(NodeError::Mvcc(e)));
                                st.metrics_batch.grpc_err += 1;
                                st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                            }
                        }
                    }
                    PendingReadKind::ReadOnlyTxn { cmd } => {
                        if recheck_follower_auth {
                            if let Err(e) = node.check_txn_permission(&item.creds, &cmd) {
                                st.send_grpc_status(item.sid, &map_node_err(e));
                                st.metrics_batch.grpc_err += 1;
                                st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                                continue;
                            }
                        }
                        match node.mvcc.eval_readonly_txn(&cmd) {
                            Ok(out) => {
                                st.enc_buf.clear();
                                encode_txn_output_into(
                                    cluster_id,
                                    member_id,
                                    raft_term,
                                    &out,
                                    &mut st.enc_buf,
                                );
                                st.send_enc_buf_grpc_unary(item.sid);
                                st.metrics_batch.grpc_ok += 1;
                                st.metrics_batch.txn_hist.record_ns(elapsed_ns);
                                st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                            }
                            Err(e) => {
                                st.send_grpc_status(item.sid, &map_node_err(NodeError::Mvcc(e)));
                                st.metrics_batch.grpc_err += 1;
                                st.metrics_batch.grpc_hist.record_ns(elapsed_ns);
                            }
                        }
                    }
                }
            }
            continue;
        }

        st.pending_reads.push_back(batch);
    }
}

pub(super) fn expire_deadlines(st: &mut H2ConnState) {
    let now_tokio = tokio::time::Instant::now();
    let now_t = Instant::now();

    let expired_writes: SmallVec<[u32; 8]> = st
        .pending_writes
        .iter()
        .filter_map(|(&sid, w)| w.deadline.is_some_and(|d| now_tokio >= d).then_some(sid))
        .collect();
    for sid in expired_writes {
        if let Some(w) = st.pending_writes.remove(&sid) {
            st.send_grpc_status(
                sid,
                &Status::deadline_exceeded("grpc-timeout deadline exceeded"),
            );
            st.metrics_batch.grpc_err += 1;
            st.metrics_batch
                .grpc_hist
                .record_ns(now_t.saturating_duration_since(w.rpc_t0).as_nanos() as u64);
        }
    }

    let expired_streams: SmallVec<[u32; 8]> = st
        .streams
        .iter()
        .filter_map(|(&sid, s)| {
            (matches!(s.mode, StreamMode::FastKv { .. })
                && s.deadline.is_some_and(|d| now_tokio >= d))
            .then_some(sid)
        })
        .collect();
    for sid in expired_streams {
        let t0 = st.streams.get(&sid).map_or(now_t, |s| s.rpc_t0);
        st.send_grpc_status(
            sid,
            &Status::deadline_exceeded("grpc-timeout deadline exceeded"),
        );
        st.metrics_batch.grpc_err += 1;
        st.metrics_batch
            .grpc_hist
            .record_ns(now_t.saturating_duration_since(t0).as_nanos() as u64);
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_kv_fallback_core(
    sid: u32,
    svc: GrpcService,
    node: Arc<KvoxNode>,
    fallback_req: FallbackKvReq,
    bridge_out_tx: mpsc::Sender<BridgeOutMsg>,
    deadline: Option<tokio::time::Instant>,
    rpc_t0: Instant,
    permits: SmallVec<[OwnedSemaphorePermit; 4]>,
) {
    use kvox_proto::etcdserverpb::kv_server::Kv;
    tokio::spawn(async move {
        let _permits = permits;
        fn attach_creds<T>(msg: T, creds: AuthCreds) -> tonic::Request<T> {
            let mut r = tonic::Request::new(msg);
            match creds {
                AuthCreds::Token(t) => {
                    if let Ok(v) = tonic::metadata::MetadataValue::try_from(t.as_str()) {
                        r.metadata_mut().insert("token", v);
                    }
                }
                AuthCreds::CertCn(cn) => {
                    r.extensions_mut().insert(PeerCertCn(Arc::from(cn)));
                }
                AuthCreds::None => {}
            }
            r
        }

        let exec_fut =
            async {
                let mut enc = BytesMut::with_capacity(256);
                match fallback_req.method {
                    FastKvMethod::Range => {
                        let req = etcdserverpb::RangeRequest::decode(fallback_req.payload)
                            .map_err(|e| {
                                Status::invalid_argument(format!("invalid RangeRequest: {e}"))
                            })?;
                        let resp = svc
                            .range(attach_creds(req, fallback_req.creds))
                            .await?
                            .into_inner();
                        let len = resp.encoded_len();
                        enc.reserve(5 + len);
                        enc.put_u8(0);
                        enc.put_u32(len as u32);
                        let _ = resp.encode(&mut enc);
                        Ok::<Bytes, Status>(enc.freeze())
                    }
                    FastKvMethod::Put => {
                        let req = etcdserverpb::PutRequest::decode(fallback_req.payload).map_err(
                            |e| Status::invalid_argument(format!("invalid PutRequest: {e}")),
                        )?;
                        let resp = svc
                            .put(attach_creds(req, fallback_req.creds))
                            .await?
                            .into_inner();
                        let len = resp.encoded_len();
                        enc.reserve(5 + len);
                        enc.put_u8(0);
                        enc.put_u32(len as u32);
                        let _ = resp.encode(&mut enc);
                        Ok(enc.freeze())
                    }
                    FastKvMethod::DeleteRange => {
                        let req = etcdserverpb::DeleteRangeRequest::decode(fallback_req.payload)
                            .map_err(|e| {
                                Status::invalid_argument(format!("invalid DeleteRangeRequest: {e}"))
                            })?;
                        let resp = svc
                            .delete_range(attach_creds(req, fallback_req.creds))
                            .await?
                            .into_inner();
                        let len = resp.encoded_len();
                        enc.reserve(5 + len);
                        enc.put_u8(0);
                        enc.put_u32(len as u32);
                        let _ = resp.encode(&mut enc);
                        Ok(enc.freeze())
                    }
                    FastKvMethod::Txn => {
                        let req = etcdserverpb::TxnRequest::decode(fallback_req.payload).map_err(
                            |e| Status::invalid_argument(format!("invalid TxnRequest: {e}")),
                        )?;
                        let resp = svc
                            .txn(attach_creds(req, fallback_req.creds))
                            .await?
                            .into_inner();
                        let len = resp.encoded_len();
                        enc.reserve(5 + len);
                        enc.put_u8(0);
                        enc.put_u32(len as u32);
                        let _ = resp.encode(&mut enc);
                        Ok(enc.freeze())
                    }
                }
            };

        let result = if let Some(dl) = deadline {
            match tokio::time::timeout_at(dl, exec_fut).await {
                Ok(r) => r,
                Err(_) => Err(Status::deadline_exceeded("grpc-timeout deadline exceeded")),
            }
        } else {
            exec_fut.await
        };

        match result {
            Ok(frame) => {
                let _ = bridge_out_tx
                    .send(BridgeOutMsg::GrpcUnaryOk { sid, frame })
                    .await;
                node.metrics
                    .grpc_handled_ok_total
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(status) => {
                let _ = bridge_out_tx
                    .send(BridgeOutMsg::GrpcStatusOnly { sid, status })
                    .await;
                node.metrics
                    .grpc_handled_err_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        node.metrics
            .grpc_handling_latency
            .observe_ns(rpc_t0.elapsed().as_nanos() as u64);
    });
}
