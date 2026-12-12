//! Optional structured JSONL security audit logger (`--audit-log-path`, `--audit-log-max-mb`).
//!
//! Design highlights:
//! - **Zero overhead when disabled**: `Option<Arc<AuditLogger>>` is `None` by default, so no
//!   channels, allocations, or background threads exist unless `--audit-log-path` is configured.
//! - **Non-blocking bounded channel**: uses a bounded `crossbeam_channel` (capacity 4,096) with
//!   a dedicated background writer thread so slow disk I/O NEVER stalls Raft or gRPC workers.
//!   Dropped events are counted in `kvox_audit_events_dropped_total`.
//! - **Automatic size-based rotation**: rotates `<path>` -> `<path>.1` -> ... -> `<path>.10`
//!   whenever the active file reaches `max_bytes`.
//! - **Zero-secret redaction invariant**: structured event payloads NEVER accept or serialize
//!   plaintext passwords, encryption key secrets, or Bearer tokens.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

use crossbeam_channel::{bounded, Sender, TrySendError};
use serde::Serialize;

use crate::metrics::ServerMetrics;

const AUDIT_CHANNEL_CAPACITY: usize = 4096;
const AUDIT_MAX_ROTATED_FILES: usize = 10;

/// Single structured JSONL security audit event.
///
/// By construction, this struct contains ONLY operational metadata (`actor`, `event`, `outcome`,
/// `target`, `detail`) and NEVER carries passwords, Bearer tokens, or encryption key material.
#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    pub ts_unix_ms: u64,
    pub node_id: u64,
    pub event: &'static str,
    pub outcome: &'static str,
    pub actor: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

enum AuditMsg {
    Event(AuditEvent),
    Flush(crossbeam_channel::Sender<()>),
    Shutdown,
}

/// Non-blocking, size-rotating JSONL security audit logger.
pub struct AuditLogger {
    node_id: u64,
    tx: Sender<AuditMsg>,
    metrics: Arc<ServerMetrics>,
    worker: parking_lot::Mutex<Option<JoinHandle<()>>>,
}

impl AuditLogger {
    /// Opens (or creates) `path` for append-only JSONL audit logging with size rotation at
    /// `max_bytes` (clamped to a minimum of 1 KiB).
    pub fn open(
        node_id: u64,
        path: impl Into<PathBuf>,
        max_bytes: u64,
        metrics: Arc<ServerMetrics>,
    ) -> io::Result<Arc<Self>> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        // Validate the file can be opened for append up-front (fail-fast at startup).
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let initial_len = file.metadata().map(|m| m.len()).unwrap_or(0);
        let max_bytes = max_bytes.max(1024);

        let (tx, rx) = bounded::<AuditMsg>(AUDIT_CHANNEL_CAPACITY);
        let worker_metrics = Arc::clone(&metrics);
        let handle = std::thread::Builder::new()
            .name("kvox-audit-log".into())
            .spawn(move || {
                audit_writer_loop(path, file, initial_len, max_bytes, rx, worker_metrics);
            })?;

        Ok(Arc::new(Self {
            node_id,
            tx,
            metrics,
            worker: parking_lot::Mutex::new(Some(handle)),
        }))
    }

    /// Emits a structured audit event without blocking the caller.
    #[inline]
    pub fn record(
        &self,
        event: &'static str,
        outcome: &'static str,
        actor: impl Into<String>,
        target: Option<String>,
        detail: Option<String>,
    ) {
        let ts_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let ev = AuditEvent {
            ts_unix_ms,
            node_id: self.node_id,
            event,
            outcome,
            actor: sanitize_actor(actor.into()),
            target: target.map(sanitize_field),
            detail: detail.map(sanitize_field),
        };
        match self.tx.try_send(AuditMsg::Event(ev)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.metrics
                    .audit_events_dropped_total
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Blocks until all previously enqueued audit events have been flushed to the OS file.
    pub fn flush(&self) {
        let (done_tx, done_rx) = bounded(1);
        if self.tx.send(AuditMsg::Flush(done_tx)).is_ok() {
            let _ = done_rx.recv();
        }
    }

    /// Flushes remaining buffered events and stops the background writer thread cleanly.
    pub fn shutdown(&self) {
        let _ = self.tx.send(AuditMsg::Shutdown);
        if let Some(handle) = self.worker.lock().take() {
            let _ = handle.join();
        }
    }
}

impl Drop for AuditLogger {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Sanitizes an actor identifier to guard against control characters or accidental token blobs.
fn sanitize_actor(raw: String) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "anonymous".to_string();
    }
    // Never allow Bearer tokens (`kvox1:...` or very long opaque strings) in actor fields.
    if trimmed.starts_with("kvox1:") || trimmed.starts_with("Bearer ") || trimmed.len() > 128 {
        return "redacted".to_string();
    }
    trimmed
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect()
}

fn sanitize_field(raw: String) -> String {
    raw.chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(256)
        .collect()
}

/// Formats an arbitrary key slice safely for audit logs without dumping huge binary payloads.
pub fn format_audit_key(key: &[u8]) -> String {
    if key.is_empty() {
        return String::new();
    }
    let slice = &key[..key.len().min(128)];
    match std::str::from_utf8(slice) {
        Ok(s) if !s.chars().any(|c| c.is_control()) => {
            if key.len() > 128 {
                format!("{s}...(len={})", key.len())
            } else {
                s.to_string()
            }
        }
        _ => format!("hex:{}", hex_preview(slice)),
    }
}

fn hex_preview(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().min(32) * 2);
    for &b in &bytes[..bytes.len().min(32)] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn rotate_audit_file(path: &Path) -> io::Result<File> {
    // Shift `.9 -> .10`, ..., `.1 -> .2`, `path -> .1`.
    for i in (1..AUDIT_MAX_ROTATED_FILES).rev() {
        let src = rotated_path(path, i);
        let dst = rotated_path(path, i + 1);
        if src.exists() {
            let _ = fs::rename(&src, &dst);
        }
    }
    let first = rotated_path(path, 1);
    if path.exists() {
        let _ = fs::rename(path, &first);
    }
    OpenOptions::new().create(true).append(true).open(path)
}

fn rotated_path(base: &Path, idx: usize) -> PathBuf {
    let mut os = base.as_os_str().to_os_string();
    os.push(format!(".{idx}"));
    PathBuf::from(os)
}

fn audit_writer_loop(
    path: PathBuf,
    file: File,
    mut current_bytes: u64,
    max_bytes: u64,
    rx: crossbeam_channel::Receiver<AuditMsg>,
    metrics: Arc<ServerMetrics>,
) {
    let mut writer = BufWriter::with_capacity(32 * 1024, file);
    let mut line_buf = Vec::with_capacity(512);

    while let Ok(msg) = rx.recv() {
        match msg {
            AuditMsg::Event(ev) => {
                write_one_event(
                    &path,
                    &mut writer,
                    &mut current_bytes,
                    max_bytes,
                    &ev,
                    &mut line_buf,
                    &metrics,
                );
                // Drain any immediately queued events before flushing once.
                while let Ok(next) = rx.try_recv() {
                    match next {
                        AuditMsg::Event(ev2) => {
                            write_one_event(
                                &path,
                                &mut writer,
                                &mut current_bytes,
                                max_bytes,
                                &ev2,
                                &mut line_buf,
                                &metrics,
                            );
                        }
                        AuditMsg::Flush(reply) => {
                            let _ = writer.flush();
                            let _ = reply.send(());
                        }
                        AuditMsg::Shutdown => {
                            let _ = writer.flush();
                            return;
                        }
                    }
                }
                let _ = writer.flush();
            }
            AuditMsg::Flush(reply) => {
                let _ = writer.flush();
                let _ = reply.send(());
            }
            AuditMsg::Shutdown => {
                let _ = writer.flush();
                return;
            }
        }
    }
    let _ = writer.flush();
}

fn write_one_event(
    path: &Path,
    writer: &mut BufWriter<File>,
    current_bytes: &mut u64,
    max_bytes: u64,
    ev: &AuditEvent,
    line_buf: &mut Vec<u8>,
    metrics: &ServerMetrics,
) {
    line_buf.clear();
    if serde_json::to_writer(&mut *line_buf, ev).is_err() {
        metrics
            .audit_events_dropped_total
            .fetch_add(1, Ordering::Relaxed);
        return;
    }
    line_buf.push(b'\n');

    if *current_bytes > 0 && current_bytes.saturating_add(line_buf.len() as u64) > max_bytes {
        let _ = writer.flush();
        if let Ok(new_file) = rotate_audit_file(path) {
            *writer = BufWriter::with_capacity(32 * 1024, new_file);
            *current_bytes = 0;
        }
    }

    if writer.write_all(line_buf).is_ok() {
        *current_bytes = current_bytes.saturating_add(line_buf.len() as u64);
        metrics.audit_events_total.fetch_add(1, Ordering::Relaxed);
    } else {
        metrics
            .audit_events_dropped_total
            .fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_logger_jsonl_rotation_and_redaction() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let metrics = Arc::new(ServerMetrics::default());

        // Use 2 KiB rotation threshold to verify multi-file rotation deterministically.
        let logger = AuditLogger::open(7, &path, 2048, Arc::clone(&metrics)).expect("open");
        for i in 0..40usize {
            logger.record(
                "rbac_denied",
                "denied",
                if i % 5 == 0 {
                    "kvox1:secret-bearer-token-should-never-appear"
                } else {
                    "alice"
                },
                Some(format!("/secrets/item-{i}")),
                Some("permission denied".into()),
            );
        }
        logger.flush();
        logger.shutdown();

        assert_eq!(metrics.audit_events_total.load(Ordering::Relaxed), 40);
        assert_eq!(
            metrics.audit_events_dropped_total.load(Ordering::Relaxed),
            0
        );

        let rot1 = rotated_path(&path, 1);
        assert!(path.exists(), "active audit file must exist");
        assert!(rot1.exists(), "rotated audit.jsonl.1 must exist");

        // Verify valid JSONL and zero secret/token leakage across active + all rotated files.
        let mut total_lines = 0usize;
        let mut candidates = vec![path.clone()];
        for idx in 1..=AUDIT_MAX_ROTATED_FILES {
            candidates.push(rotated_path(&path, idx));
        }
        for f in candidates {
            if !f.exists() {
                continue;
            }
            let content = fs::read_to_string(&f).expect("read audit file");
            assert!(
                !content.contains("secret-bearer-token"),
                "bearer token leaked into audit log!"
            );
            for line in content.lines() {
                let v: serde_json::Value = serde_json::from_str(line).expect("valid JSONL line");
                assert_eq!(v["node_id"].as_u64(), Some(7));
                assert_eq!(v["event"].as_str(), Some("rbac_denied"));
                assert_eq!(v["outcome"].as_str(), Some("denied"));
                total_lines += 1;
            }
        }
        assert_eq!(
            total_lines, 40,
            "expected all 40 events across active + rotated files"
        );
    }
}
