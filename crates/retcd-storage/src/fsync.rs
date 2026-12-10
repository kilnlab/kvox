//! Isolated low-level OS file synchronization and preallocation primitives.
//!
//! This is the ONLY module in the workspace permitted to use `unsafe` code,
//! strictly scoped to POSIX/Darwin `fcntl`/`fsync` syscalls on live file descriptors.

#![allow(unsafe_code)]

use std::fs::File;
use std::io;
use std::path::Path;

/// Durability barrier mode for WAL and Snapshot persistence.
///
/// On macOS (Darwin), stock Go `etcd` invokes `fcntl(fd, F_FULLFSYNC)` on every
/// WAL flush. Therefore `SyncMode::Full` is the default and MUST be used for
/// apples-to-apples comparisons against `etcd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SyncMode {
    /// Strictest physical durability barrier (`F_FULLFSYNC` on macOS, `fdatasync` on Linux).
    #[default]
    Full,
    /// POSIX `fsync(fd)` (flushes OS buffers to drive cache; weaker than `F_FULLFSYNC` on macOS).
    Fsync,
    /// Disable disk sync barriers (testing/ablation only — never use for durable benchmarks).
    None,
}

impl std::str::FromStr for SyncMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "full" | "fullfsync" => Ok(Self::Full),
            "fsync" => Ok(Self::Fsync),
            "none" | "unsafe-no-fsync" => Ok(Self::None),
            other => Err(format!(
                "invalid wal sync mode '{other}', expected one of: full, fsync, none"
            )),
        }
    }
}

/// Flushes a file to persistent storage according to `mode`.
pub fn sync_file(file: &File, mode: SyncMode) -> io::Result<()> {
    match mode {
        SyncMode::None => Ok(()),
        SyncMode::Fsync => fsync_raw(file),
        SyncMode::Full => full_fsync_raw(file),
    }
}

/// Flushes directory metadata (needed after segment creation or atomic snapshot rename).
pub fn sync_dir(dir: &Path, mode: SyncMode) -> io::Result<()> {
    if mode == SyncMode::None {
        return Ok(());
    }
    let f = File::open(dir)?;
    sync_file(&f, mode)
}

/// Hints the OS kernel to bypass unified page cache for background sequential writes
/// (snapshots, cold value log segments) so they do not flood dirty pages and stall
/// foreground WAL `F_FULLFSYNC` barriers on macOS APFS.
pub fn set_nocache(file: &File, enabled: bool) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let flag: libc::c_int = i32::from(enabled);
        // SAFETY: `fd` is a valid open file descriptor borrowed from `&File`, and
        // `F_NOCACHE` takes a single `c_int` flag on Darwin.
        let rc = unsafe { libc::fcntl(fd, libc::F_NOCACHE, flag) };
        if rc == -1 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOTSUP) && err.raw_os_error() != Some(libc::EINVAL)
            {
                return Err(err);
            }
        }
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (file, enabled);
        Ok(())
    }
}

/// Preallocates `size` bytes on disk for a newly created WAL segment so sequential
/// writes avoid per-write extent allocation metadata updates during `F_FULLFSYNC`.
pub fn preallocate(file: &File, size: u64) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        let mut fstore = libc::fstore_t {
            fst_flags: libc::F_ALLOCATEALL,
            fst_posmode: libc::F_PEOFPOSMODE,
            fst_offset: 0,
            fst_length: size as libc::off_t,
            fst_bytesalloc: 0,
        };
        // SAFETY: `fd` is an open file descriptor borrowed from `&File` for the duration
        // of the syscall, and `&mut fstore` points to a valid `libc::fstore_t` struct.
        let rc = unsafe { libc::fcntl(fd, libc::F_PREALLOCATE, &mut fstore) };
        if rc == -1 {
            let err = io::Error::last_os_error();
            // ENOTSUP or EINVAL (e.g. tmpfs or already allocated) is non-fatal;
            // fall through to set_len.
            if err.raw_os_error() != Some(libc::ENOTSUP) && err.raw_os_error() != Some(libc::EINVAL)
            {
                return Err(err);
            }
        }
        file.set_len(size)?;
        Ok(())
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        file.set_len(size)?;
        Ok(())
    }

    #[cfg(not(unix))]
    {
        file.set_len(size)?;
        Ok(())
    }
}

#[cfg(unix)]
fn fsync_raw(file: &File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = file.as_raw_fd();
    // SAFETY: `fd` is a valid open file descriptor borrowed from `&File`.
    let rc = unsafe { libc::fsync(fd) };
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(unix))]
fn fsync_raw(file: &File) -> io::Result<()> {
    file.sync_data()
}

#[cfg(target_os = "macos")]
fn full_fsync_raw(file: &File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    let fd = file.as_raw_fd();
    // SAFETY: `fd` is a valid open file descriptor borrowed from `&File`, and
    // `F_FULLFSYNC` takes no additional pointer arguments on Darwin.
    let rc = unsafe { libc::fcntl(fd, libc::F_FULLFSYNC) };
    if rc == -1 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOTSUP) {
            return fsync_raw(file);
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "macos")))]
fn full_fsync_raw(file: &File) -> io::Result<()> {
    file.sync_data()
}

#[cfg(not(unix))]
fn full_fsync_raw(file: &File) -> io::Result<()> {
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;

    #[test]
    fn test_preallocate_and_sync_modes() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("seg.wal");
        let mut f = File::options()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&path)
            .expect("open");
        preallocate(&f, 1024 * 1024).expect("preallocate");
        assert_eq!(f.metadata().expect("meta").len(), 1024 * 1024);
        f.write_all(b"hello retcd").expect("write");
        sync_file(&f, SyncMode::None).expect("sync none");
        sync_file(&f, SyncMode::Fsync).expect("sync fsync");
        sync_file(&f, SyncMode::Full).expect("sync full");
        sync_dir(dir.path(), SyncMode::Full).expect("sync dir");
    }
}
