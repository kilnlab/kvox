//! Lightweight, lock-free, connection-owned HTTP/2 + gRPC unary client.
//!
//! Speaks 100% standard wire-level HTTP/2 gRPC (`application/grpc` + protobuf) to
//! both stock Go `etcd` and `kvox`, avoiding `tonic`/`h2` client-side mutex bottlenecks
//! so benchmarks measure true server performance rather than client mutex contention.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use hdrhistogram::Histogram;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const FRAME_DATA: u8 = 0x00;
const FRAME_HEADERS: u8 = 0x01;
const FRAME_RST_STREAM: u8 = 0x03;
const FRAME_SETTINGS: u8 = 0x04;
const FRAME_PING: u8 = 0x06;
const FRAME_GOAWAY: u8 = 0x07;
const FRAME_WINDOW_UPDATE: u8 = 0x08;

const FLAG_END_STREAM: u8 = 0x01;
const FLAG_ACK: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;

/// Pre-encoded static HPACK request header block for a fixed `:path` and `:authority`.
pub struct PreEncodedHeaders {
    block: Bytes,
}

impl PreEncodedHeaders {
    pub fn new_with_scheme(authority: &str, path: &str, https: bool) -> Self {
        let mut b = BytesMut::with_capacity(64 + authority.len() + path.len());
        // :method: POST -> static index 3 => 0x83
        b.put_u8(0x83);
        // :scheme: http (index 6 => 0x86) or https (index 7 => 0x87)
        b.put_u8(if https { 0x87 } else { 0x86 });
        // :path -> literal without indexing, name static index 4 => 0x04
        b.put_u8(0x04);
        put_hpack_str(&mut b, path.as_bytes());
        // :authority -> literal without indexing, name static index 1 => 0x01
        b.put_u8(0x01);
        put_hpack_str(&mut b, authority.as_bytes());
        // content-type: application/grpc -> literal without indexing, name static index 31 => 0x0f, 0x10
        b.put_u8(0x0f);
        b.put_u8(0x10);
        put_hpack_str(&mut b, b"application/grpc");
        // te: trailers -> literal without indexing, new name
        b.put_u8(0x00);
        put_hpack_str(&mut b, b"te");
        put_hpack_str(&mut b, b"trailers");
        Self { block: b.freeze() }
    }
}

fn put_hpack_str(dst: &mut BytesMut, s: &[u8]) {
    let len = s.len();
    if len < 127 {
        dst.put_u8(len as u8);
    } else {
        dst.put_u8(127);
        let mut rem = len - 127;
        while rem >= 128 {
            dst.put_u8(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        dst.put_u8(rem as u8);
    }
    dst.put_slice(s);
}

#[inline]
fn write_frame_hdr(dst: &mut BytesMut, len: usize, ftype: u8, flags: u8, stream_id: u32) {
    dst.put_u8(((len >> 16) & 0xff) as u8);
    dst.put_u8(((len >> 8) & 0xff) as u8);
    dst.put_u8((len & 0xff) as u8);
    dst.put_u8(ftype);
    dst.put_u8(flags);
    dst.put_u32(stream_id & 0x7fff_ffff);
}

/// Runs `inflight_per_conn` pipelined unary gRPC requests concurrently over ONE TCP/HTTP2
/// (or rustls TLS/mTLS HTTP/2) connection with zero mutexes and batched reads/writes.
///
/// `next_req` returns `(header_block_idx, encoded_protobuf_payload)`.
pub async fn run_pipelined_h2_conn<F>(
    addr: String,
    headers: Arc<Vec<PreEncodedHeaders>>,
    inflight_target: usize,
    tls_connector: Option<Arc<TlsConnector>>,
    recording: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    next_req: F,
) -> anyhow::Result<(Histogram<u64>, u64)>
where
    F: FnMut() -> (usize, Bytes),
{
    let host_port = addr
        .strip_prefix("http://")
        .or_else(|| addr.strip_prefix("https://"))
        .unwrap_or(&addr);
    let tcp = TcpStream::connect(host_port).await?;
    let _ = tcp.set_nodelay(true);

    if let Some(connector) = tls_connector {
        let host = host_port.split(':').next().unwrap_or("127.0.0.1");
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|e| anyhow::anyhow!("invalid TLS server name '{host}': {e}"))?;
        let tls_stream = connector.connect(server_name, tcp).await?;
        run_pipelined_h2_stream(
            tls_stream,
            headers,
            inflight_target,
            recording,
            stop,
            next_req,
        )
        .await
    } else {
        run_pipelined_h2_stream(tcp, headers, inflight_target, recording, stop, next_req).await
    }
}

async fn run_pipelined_h2_stream<S, F>(
    mut tcp: S,
    headers: Arc<Vec<PreEncodedHeaders>>,
    inflight_target: usize,
    recording: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    mut next_req: F,
) -> anyhow::Result<(Histogram<u64>, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut() -> (usize, Bytes),
{
    let mut read_buf = BytesMut::with_capacity(128 * 1024);
    let mut write_buf = BytesMut::with_capacity(128 * 1024);

    // Send HTTP/2 preface + SETTINGS + large connection WINDOW_UPDATE.
    write_buf.put_slice(CLIENT_PREFACE);
    write_frame_hdr(&mut write_buf, 18, FRAME_SETTINGS, 0, 0);
    write_buf.put_u16(0x03); // MAX_CONCURRENT_STREAMS
    write_buf.put_u32(4096);
    write_buf.put_u16(0x04); // INITIAL_WINDOW_SIZE = 4 MiB
    write_buf.put_u32(4 * 1024 * 1024);
    write_buf.put_u16(0x05); // MAX_FRAME_SIZE = 1 MiB
    write_buf.put_u32(1024 * 1024);
    write_frame_hdr(&mut write_buf, 4, FRAME_WINDOW_UPDATE, 0, 0);
    write_buf.put_u32(16 * 1024 * 1024);

    let mut next_stream_id: u32 = 1;
    let mut inflight: Vec<(u32, Instant)> = Vec::with_capacity(inflight_target + 4);
    let mut hist = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)?;
    let mut errors: u64 = 0;
    let mut recv_unacked: u32 = 0;

    // Seed initial pipelined batch of `inflight_target` streams!
    let now = Instant::now();
    for _ in 0..inflight_target {
        let sid = next_stream_id;
        next_stream_id = next_stream_id.wrapping_add(2);
        let (hidx, payload) = next_req();
        let hblock = &headers[hidx].block;
        write_frame_hdr(
            &mut write_buf,
            hblock.len(),
            FRAME_HEADERS,
            FLAG_END_HEADERS,
            sid,
        );
        write_buf.put_slice(hblock);
        write_frame_hdr(
            &mut write_buf,
            5 + payload.len(),
            FRAME_DATA,
            FLAG_END_STREAM,
            sid,
        );
        write_buf.put_u8(0);
        write_buf.put_u32(payload.len() as u32);
        write_buf.put_slice(&payload);
        inflight.push((sid, now));
    }
    tcp.write_all(&write_buf).await?;
    tcp.flush().await?;
    write_buf.clear();

    while !stop.load(Ordering::Relaxed) {
        let n = tcp.read_buf(&mut read_buf).await?;
        if n == 0 {
            break;
        }

        let mut completed_this_read = 0usize;
        while read_buf.len() >= 9 {
            let frame_len = ((read_buf[0] as usize) << 16)
                | ((read_buf[1] as usize) << 8)
                | (read_buf[2] as usize);
            if read_buf.len() < 9 + frame_len {
                break;
            }
            let ftype = read_buf[3];
            let flags = read_buf[4];
            let sid =
                u32::from_be_bytes([read_buf[5] & 0x7f, read_buf[6], read_buf[7], read_buf[8]]);
            read_buf.advance(9);
            let payload = read_buf.split_to(frame_len);

            match ftype {
                FRAME_SETTINGS if (flags & FLAG_ACK) == 0 => {
                    write_frame_hdr(&mut write_buf, 0, FRAME_SETTINGS, FLAG_ACK, 0);
                }
                FRAME_PING if (flags & FLAG_ACK) == 0 && payload.len() == 8 => {
                    write_frame_hdr(&mut write_buf, 8, FRAME_PING, FLAG_ACK, 0);
                    write_buf.put_slice(&payload);
                }
                FRAME_DATA => {
                    recv_unacked = recv_unacked.saturating_add(frame_len as u32);
                    if recv_unacked >= 2 * 1024 * 1024 {
                        write_frame_hdr(&mut write_buf, 4, FRAME_WINDOW_UPDATE, 0, 0);
                        write_buf.put_u32(recv_unacked);
                        recv_unacked = 0;
                    }
                    if (flags & FLAG_END_STREAM) != 0 {
                        if let Some(pos) = inflight.iter().position(|(id, _)| *id == sid) {
                            let (_, t0) = inflight.swap_remove(pos);
                            if recording.load(Ordering::Relaxed) {
                                let us = t0.elapsed().as_micros().clamp(1, 60_000_000) as u64;
                                let _ = hist.record(us);
                            }
                            completed_this_read += 1;
                        }
                    }
                }
                FRAME_HEADERS if (flags & FLAG_END_STREAM) != 0 => {
                    if let Some(pos) = inflight.iter().position(|(id, _)| *id == sid) {
                        let (_, t0) = inflight.swap_remove(pos);
                        if recording.load(Ordering::Relaxed) {
                            // Check for non-zero grpc-status in trailers (rare error check)
                            if payload.windows(12).any(|w| w == b"grpc-message") {
                                errors += 1;
                            } else {
                                let us = t0.elapsed().as_micros().clamp(1, 60_000_000) as u64;
                                let _ = hist.record(us);
                            }
                        }
                        completed_this_read += 1;
                    }
                }
                FRAME_RST_STREAM => {
                    if let Some(pos) = inflight.iter().position(|(id, _)| *id == sid) {
                        inflight.swap_remove(pos);
                        if recording.load(Ordering::Relaxed) {
                            errors += 1;
                        }
                        completed_this_read += 1;
                    }
                }
                FRAME_GOAWAY => {
                    return Ok((hist, errors));
                }
                _ => {}
            }
        }

        // Refill completed slots in ONE batched write_all!
        if completed_this_read > 0 && !stop.load(Ordering::Relaxed) {
            let now = Instant::now();
            while inflight.len() < inflight_target {
                let sid = next_stream_id;
                next_stream_id = next_stream_id.wrapping_add(2);
                if next_stream_id >= 0x7fff_0000 {
                    // Reached max HTTP/2 stream ID (1 billion requests on 1 conn)
                    return Ok((hist, errors));
                }
                let (hidx, payload) = next_req();
                let hblock = &headers[hidx].block;
                write_frame_hdr(
                    &mut write_buf,
                    hblock.len(),
                    FRAME_HEADERS,
                    FLAG_END_HEADERS,
                    sid,
                );
                write_buf.put_slice(hblock);
                write_frame_hdr(
                    &mut write_buf,
                    5 + payload.len(),
                    FRAME_DATA,
                    FLAG_END_STREAM,
                    sid,
                );
                write_buf.put_u8(0);
                write_buf.put_u32(payload.len() as u32);
                write_buf.put_slice(&payload);
                inflight.push((sid, now));
            }
        }

        if !write_buf.is_empty() {
            tcp.write_all(&write_buf).await?;
            tcp.flush().await?;
            write_buf.clear();
        }
    }

    Ok((hist, errors))
}

/// Runs an exact finite number of pipelined unary gRPC requests over ONE HTTP/2 connection
/// until `next_req` returns `None` and all in-flight responses have drained.
pub async fn run_pipelined_h2_conn_exact<F>(
    addr: String,
    headers: Arc<Vec<PreEncodedHeaders>>,
    inflight_target: usize,
    tls_connector: Option<Arc<TlsConnector>>,
    next_req: F,
) -> anyhow::Result<(Histogram<u64>, u64)>
where
    F: FnMut() -> Option<(usize, Bytes)>,
{
    let host_port = addr
        .strip_prefix("http://")
        .or_else(|| addr.strip_prefix("https://"))
        .unwrap_or(&addr);
    let tcp = TcpStream::connect(host_port).await?;
    let _ = tcp.set_nodelay(true);

    if let Some(connector) = tls_connector {
        let host = host_port.split(':').next().unwrap_or("127.0.0.1");
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|e| anyhow::anyhow!("invalid TLS server name '{host}': {e}"))?;
        let tls_stream = connector.connect(server_name, tcp).await?;
        run_pipelined_h2_stream_exact(tls_stream, headers, inflight_target, next_req).await
    } else {
        run_pipelined_h2_stream_exact(tcp, headers, inflight_target, next_req).await
    }
}

async fn run_pipelined_h2_stream_exact<S, F>(
    mut tcp: S,
    headers: Arc<Vec<PreEncodedHeaders>>,
    inflight_target: usize,
    mut next_req: F,
) -> anyhow::Result<(Histogram<u64>, u64)>
where
    S: AsyncRead + AsyncWrite + Unpin,
    F: FnMut() -> Option<(usize, Bytes)>,
{
    let mut read_buf = BytesMut::with_capacity(128 * 1024);
    let mut write_buf = BytesMut::with_capacity(128 * 1024);

    write_buf.put_slice(CLIENT_PREFACE);
    write_frame_hdr(&mut write_buf, 18, FRAME_SETTINGS, 0, 0);
    write_buf.put_u16(0x03);
    write_buf.put_u32(4096);
    write_buf.put_u16(0x04);
    write_buf.put_u32(4 * 1024 * 1024);
    write_buf.put_u16(0x05);
    write_buf.put_u32(1024 * 1024);
    write_frame_hdr(&mut write_buf, 4, FRAME_WINDOW_UPDATE, 0, 0);
    write_buf.put_u32(16 * 1024 * 1024);

    let mut next_stream_id: u32 = 1;
    let mut inflight: Vec<(u32, Instant)> = Vec::with_capacity(inflight_target + 4);
    let mut hist = Histogram::<u64>::new_with_bounds(1, 60_000_000, 3)?;
    let mut errors: u64 = 0;
    let mut recv_unacked: u32 = 0;
    let mut exhausted = false;

    for _ in 0..inflight_target {
        let Some((hidx, payload)) = next_req() else {
            exhausted = true;
            break;
        };
        let sid = next_stream_id;
        next_stream_id = next_stream_id.wrapping_add(2);
        let hblock = &headers[hidx].block;
        write_frame_hdr(
            &mut write_buf,
            hblock.len(),
            FRAME_HEADERS,
            FLAG_END_HEADERS,
            sid,
        );
        write_buf.put_slice(hblock);
        write_frame_hdr(
            &mut write_buf,
            5 + payload.len(),
            FRAME_DATA,
            FLAG_END_STREAM,
            sid,
        );
        write_buf.put_u8(0);
        write_buf.put_u32(payload.len() as u32);
        write_buf.put_slice(&payload);
        inflight.push((sid, Instant::now()));
    }
    tcp.write_all(&write_buf).await?;
    tcp.flush().await?;
    write_buf.clear();

    while !inflight.is_empty() {
        let n = tcp.read_buf(&mut read_buf).await?;
        if n == 0 {
            break;
        }
        let mut completed_this_read = 0usize;
        while read_buf.len() >= 9 {
            let frame_len = ((read_buf[0] as usize) << 16)
                | ((read_buf[1] as usize) << 8)
                | (read_buf[2] as usize);
            if read_buf.len() < 9 + frame_len {
                break;
            }
            let ftype = read_buf[3];
            let flags = read_buf[4];
            let sid =
                u32::from_be_bytes([read_buf[5] & 0x7f, read_buf[6], read_buf[7], read_buf[8]]);
            read_buf.advance(9);
            let payload = read_buf.split_to(frame_len);

            match ftype {
                FRAME_SETTINGS if (flags & FLAG_ACK) == 0 => {
                    write_frame_hdr(&mut write_buf, 0, FRAME_SETTINGS, FLAG_ACK, 0);
                }
                FRAME_PING if (flags & FLAG_ACK) == 0 && payload.len() == 8 => {
                    write_frame_hdr(&mut write_buf, 8, FRAME_PING, FLAG_ACK, 0);
                    write_buf.put_slice(&payload);
                }
                FRAME_DATA => {
                    recv_unacked = recv_unacked.saturating_add(frame_len as u32);
                    if recv_unacked >= 2 * 1024 * 1024 {
                        write_frame_hdr(&mut write_buf, 4, FRAME_WINDOW_UPDATE, 0, 0);
                        write_buf.put_u32(recv_unacked);
                        recv_unacked = 0;
                    }
                    if (flags & FLAG_END_STREAM) != 0 {
                        if let Some(pos) = inflight.iter().position(|(id, _)| *id == sid) {
                            let (_, t0) = inflight.swap_remove(pos);
                            let _ =
                                hist.record(t0.elapsed().as_micros().clamp(1, 60_000_000) as u64);
                            completed_this_read += 1;
                        }
                    }
                }
                FRAME_HEADERS if (flags & FLAG_END_STREAM) != 0 => {
                    if let Some(pos) = inflight.iter().position(|(id, _)| *id == sid) {
                        let (_, t0) = inflight.swap_remove(pos);
                        if payload.windows(12).any(|w| w == b"grpc-message") {
                            errors += 1;
                        } else {
                            let _ =
                                hist.record(t0.elapsed().as_micros().clamp(1, 60_000_000) as u64);
                        }
                        completed_this_read += 1;
                    }
                }
                FRAME_RST_STREAM => {
                    if let Some(pos) = inflight.iter().position(|(id, _)| *id == sid) {
                        inflight.swap_remove(pos);
                        errors += 1;
                        completed_this_read += 1;
                    }
                }
                FRAME_GOAWAY => return Ok((hist, errors)),
                _ => {}
            }
        }

        if completed_this_read > 0 && !exhausted {
            while inflight.len() < inflight_target {
                let Some((hidx, payload)) = next_req() else {
                    exhausted = true;
                    break;
                };
                let sid = next_stream_id;
                next_stream_id = next_stream_id.wrapping_add(2);
                let hblock = &headers[hidx].block;
                write_frame_hdr(
                    &mut write_buf,
                    hblock.len(),
                    FRAME_HEADERS,
                    FLAG_END_HEADERS,
                    sid,
                );
                write_buf.put_slice(hblock);
                write_frame_hdr(
                    &mut write_buf,
                    5 + payload.len(),
                    FRAME_DATA,
                    FLAG_END_STREAM,
                    sid,
                );
                write_buf.put_u8(0);
                write_buf.put_u32(payload.len() as u32);
                write_buf.put_slice(&payload);
                inflight.push((sid, Instant::now()));
            }
        }

        if !write_buf.is_empty() {
            tcp.write_all(&write_buf).await?;
            tcp.flush().await?;
            write_buf.clear();
        }
    }

    Ok((hist, errors))
}
